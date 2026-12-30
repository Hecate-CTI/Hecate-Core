"""Where a job's data may go. Every model call and outside service asks here.

The rules:

* Every input is ``public`` or ``private``. No label means private, and only a
  person can set public. ``restricted`` is private data that may never reach a
  cloud model: client logs, query results, credentials and hostnames.
* A job takes the strictest label of anything in it, and never drops back.
* Anything not public uses the local model only. If that fails the job stops
  with an error. It never falls back to the cloud.
* A client can approve cloud *models* for private data in their own workspace.
  That is off by default, records who approved it and when, and never covers
  restricted data or any other outside service.

Three layers enforce this:

1. ``guarded_model_call`` wraps ``complete`` on every ``LLMProvider``, outside
   the retry, circuit-breaker and logging wrappers, so routing, retries,
   escalation and tier settings all pass through it.
2. ``require_outside`` is called by search, enrichment, page fetches and
   notifications before they start.
3. ``install_network_guard`` adds a Python audit hook that refuses any other
   outside connection while a non-public job runs, including from code nobody
   thought to list.
"""

from __future__ import annotations

import functools
import ipaddress
import json
import logging
import os
import re
import socket
import sys
import threading
import time
import urllib.request
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from contextvars import ContextVar, copy_context
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence
from urllib.parse import urlsplit

from hecate_agent.core import run_cost

logger = logging.getLogger(__name__)

PUBLIC = "public"
PRIVATE = "private"
RESTRICTED = "restricted"
_ORDER = (PUBLIC, PRIVATE, RESTRICTED)

APPROVAL_FILE = Path(".hecate") / "cloud-approval.json"
CALLS_FILE = Path(".hecate") / "data-calls.jsonl"


class DataRuleError(RuntimeError):
    """The data rules do not allow this call."""


class JobStoppedError(DataRuleError):
    """The job may not go on. Raised again on leaving the job if a caller swallowed it."""


class LocalModelError(JobStoppedError):
    """The local model could not answer for a job that may not use the cloud."""


class CostCapError(JobStoppedError):
    """The next paid call could pass the run's cost cap."""


_STOPS = {error.__name__: error for error in (LocalModelError, CostCapError)}


def clean_label(value: Any) -> str:
    """``value`` as a label. Anything unknown, missing or misspelt is private."""
    text = value.strip().lower() if isinstance(value, str) else ""
    return text if text in _ORDER else PRIVATE


def strictest(*labels: Any) -> str:
    """The strictest of ``labels``; private when there are none."""
    return max((clean_label(label) for label in labels), key=_ORDER.index, default=PRIVATE)


def person_label(name: Optional[str]) -> str:
    """Public when a person put their name to it, private otherwise. The log keeps the name."""
    if not (name or "").strip():
        return PRIVATE
    _log({"event": "labelled_public", "by": str(name).strip()})
    return PUBLIC


# ---------------------------------------------------------------------------
# Jobs
# ---------------------------------------------------------------------------


class Job:
    """One piece of work, its label, and a record of the models it used."""

    def __init__(self, label: Any = PRIVATE) -> None:
        self._lock = threading.Lock()
        self._label = clean_label(label)
        self._reasons: List[str] = []
        self._models: Dict[str, str] = {}
        self._unrecorded = 0
        self._failure = ""
        self._stopped_by = LocalModelError.__name__
        self.run_id = run_cost.new_run_id()

    @property
    def label(self) -> str:
        return self._label

    @property
    def failure(self) -> str:
        return self._failure

    def include(self, label: Any, what: str = "") -> None:
        """Add something with ``label`` to the job. This can only make it stricter."""
        with self._lock:
            raised = strictest(self._label, label)
            if raised != self._label:
                self._label = raised
                if what:
                    self._reasons.append(f"{raised}: {what}")

    def used_model(self, model: str, local: bool) -> None:
        with self._lock:
            # One name can be served from both places; "cloud" is the one that matters.
            self._models[model] = "local" if local and self._models.get(model) != "cloud" else "cloud"

    def fail(self, reason: str, kind: str = LocalModelError.__name__) -> None:
        """Stop the job. Later calls are refused even if a caller swallowed the error."""
        with self._lock:
            if not self._failure:
                self._failure = reason
                self._stopped_by = kind if kind in _STOPS else LocalModelError.__name__

    def check(self) -> None:
        if self._failure:
            raise _STOPS[self._stopped_by](self._failure)

    def lost_record(self) -> None:
        """A worker ended without saying which models it used."""
        with self._lock:
            self._unrecorded += 1

    def summary(self) -> Dict[str, Any]:
        """What a hunt pack shows: the label, and where its text was generated."""
        with self._lock:
            places = set(self._models.values())
            if self._unrecorded:
                made = "unknown"
            elif not places:
                made = "no model"
            else:
                made = places.pop() if len(places) == 1 else "local and cloud"
            return {
                "label": self._label,
                "generated": made,
                "models": dict(sorted(self._models.items())),
                "reasons": list(self._reasons),
                "failure": self._failure,
                "failure_kind": self._stopped_by if self._failure else "",
                "cost_usd": run_cost.spent(self.run_id) if "cloud" in self._models.values() else 0.0,
            }

    def merge(self, summary: Mapping[str, Any]) -> None:
        """Take in the summary of a worker that ran part of this job."""
        self.include(summary.get("label"), "; ".join(str(r) for r in summary.get("reasons") or []))
        for model, place in dict(summary.get("models") or {}).items():
            self.used_model(str(model), place == "local")
        if summary.get("generated") == "unknown":
            self.lost_record()
        if summary.get("failure"):
            self.fail(str(summary["failure"]), str(summary.get("failure_kind") or ""))


_job: ContextVar[Optional[Job]] = ContextVar("hecate_data_job", default=None)
#: Where a call that has already been checked may connect: "*" for its own
#: destination, whatever that is, or the exact hosts and addresses.
_permitted: ContextVar[frozenset[str]] = ContextVar("hecate_data_permitted", default=frozenset())
_ANYWHERE = frozenset({"*"})
_calling: ContextVar[Any] = ContextVar("hecate_data_calling", default=None)


@contextmanager
def job(label: Any = PRIVATE) -> Iterator[Job]:
    """Run a job under ``label``. Inside another job, this joins it and can only make it stricter.

    Leaving the outermost job raises if its local model failed, even when the
    code inside caught the error and carried on.
    """
    outer = _job.get()
    if outer is not None:
        outer.include(label)
        yield outer
        return
    install_network_guard()
    current = Job(label)
    token = _job.set(current)
    try:
        yield current
    finally:
        _job.reset(token)
    current.check()


def current_job() -> Optional[Job]:
    return _job.get()


def current_label() -> str:
    """The label calls are checked against. Work outside any job is unlabeled, so private."""
    active = _job.get()
    return active.label if active is not None else PRIVATE


def include(label: Any, what: str = "") -> None:
    """Record that something with ``label`` joined the current job."""
    active = _job.get()
    if active is not None:
        active.include(label, what)


def include_document(frontmatter: Any, what: str) -> None:
    """A stored hunt or research file joined the job. One without a label is private."""
    include(frontmatter.get("data_label") if isinstance(frontmatter, Mapping) else None, what)


class LabelledThreadPoolExecutor(ThreadPoolExecutor):
    """A thread pool whose tasks keep the label of the job that submitted them.

    New threads start with an empty context, so with the standard pool a
    private job's work would run outside the job and its network guard.
    """

    def submit(self, fn: Callable[..., Any], /, *args: Any, **kwargs: Any) -> "Future[Any]":
        return super().submit(copy_context().run, fn, *args, **kwargs)


# ---------------------------------------------------------------------------
# The client's approval for cloud models
# ---------------------------------------------------------------------------


def _workspace() -> Path:
    from hecate_agent.core.workspace import workspace_root

    return workspace_root()


def cloud_approval(workspace: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    """This workspace's approval, or None. An unreadable or incomplete file is no approval."""
    try:
        data = json.loads(((workspace or _workspace()) / APPROVAL_FILE).read_text(encoding="utf-8"))
        if (
            data["cloud_models"] is True
            and str(data["approved_by"]).strip()
            and datetime.fromisoformat(data["approved_at"])
            and isinstance(data["client_names"], list)
            and any(str(name).strip() for name in data["client_names"])
        ):
            return dict(data)
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None


def approve_cloud(approved_by: str, client_names: Sequence[str], workspace: Optional[Path] = None) -> Path:
    """Record a person's approval of cloud models for this workspace's private data.

    ``client_names`` are the client's domains and host-name prefixes. They are
    required because a bare host name cannot be recognised without them.
    """
    by = approved_by.strip()
    names = sorted({name.strip() for name in client_names if name.strip()})
    if not by:
        raise ValueError("Name the person who approved this")
    if not names:
        raise ValueError("Give at least one client domain or host-name prefix, so it can be kept out of cloud calls")
    target = (workspace or _workspace()) / APPROVAL_FILE
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    record = {
        "cloud_models": True,
        "approved_by": by,
        "approved_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "client_names": names,
    }
    temporary = target.with_suffix(".tmp")
    temporary.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    temporary.replace(target)
    _log({"event": "cloud_approved", "by": by}, workspace)
    return target


def revoke_cloud(revoked_by: str, workspace: Optional[Path] = None) -> bool:
    """Withdraw the approval. The log keeps who gave it and who withdrew it."""
    if not revoked_by.strip():
        raise ValueError("Name the person who revoked this")
    target = (workspace or _workspace()) / APPROVAL_FILE
    existed = target.exists()
    target.unlink(missing_ok=True)
    if existed:
        _log({"event": "cloud_revoked", "by": revoked_by.strip()}, workspace)
    return existed


# ---------------------------------------------------------------------------
# Data that never goes to a cloud model
# ---------------------------------------------------------------------------

_CREDENTIAL = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
    r"|\beyJ[\w-]{8,}\.eyJ[\w-]{8,}\."  # JWT
    r"|\bbearer\s+[\w.~+/-]{16,}"
    r"|\b\w*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token)\b[\"']?\s*[:=]\s*[\"']?[^\s\"',;]{4,}"
    r"|://[^\s/:@]+:[^\s/@]+@",
    re.I,
)
_INTERNAL_HOST = re.compile(
    r"\b[a-z0-9][\w-]*(?:\.[\w-]+)*\.(?:local|localdomain|internal|intranet|lan|corp|home\.arpa)\b"
    r"|\\\\[a-z0-9][\w.-]*\\",
    re.I,
)
_IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
_SECRET_VARIABLE = re.compile(r"(?:_KEY|_TOKEN|_SECRET|_PASSWORD|_WEBHOOK_URL)$")


def _configured_secret(text: str, minimum: int) -> bool:
    return any(
        len(value) >= minimum and not value.isdigit() and value in text
        for name, value in os.environ.items()
        if _SECRET_VARIABLE.search(name.upper())
    )


def _never_cloud(text: str, approval: Mapping[str, Any]) -> str:
    """Why private ``text`` must stay local despite an approval, or an empty string."""
    if _configured_secret(text, 6) or _CREDENTIAL.search(text):
        return "a credential"
    names = [str(name) for name in approval["client_names"]] + [socket.gethostname()]
    if any(re.search(r"(?<![a-z0-9])" + re.escape(name), text, re.I) for name in names if name.strip()):
        return "a client name"
    if _INTERNAL_HOST.search(text):
        return "an internal host name"
    for match in _IPV4.findall(text):
        try:
            if ipaddress.ip_address(match).is_private:
                return "an internal address"
        except ValueError:
            continue
    return ""


def _cloud_allowed(messages: Any) -> bool:
    label = current_label()
    text = "\n".join(str(message.get("content", "")) for message in messages or [])
    if label == PUBLIC:
        if not _configured_secret(text, 12):
            return True
        include(RESTRICTED, "a configured credential")
        return False
    if label != PRIVATE:
        return False
    approval = cloud_approval()
    if approval is None:
        return False
    reason = _never_cloud(text, approval)
    if reason:
        include(RESTRICTED, reason)
    return not reason


# ---------------------------------------------------------------------------
# The local model
# ---------------------------------------------------------------------------


def _endpoint(url: str) -> tuple[str, int]:
    parts = urlsplit(url if "://" in url else f"http://{url}")
    return (parts.hostname or "").lower(), parts.port or (443 if parts.scheme == "https" else 80)


def _is_local_address(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        return False
    mapped = getattr(ip, "ipv4_mapped", None)
    ip = mapped or ip
    return ip.is_loopback or (ip.is_private and not ip.is_unspecified and not ip.is_reserved)


def _local_addresses(url: str) -> set[str]:
    """The addresses ``url`` resolves to when every one is on this machine or network, else none."""
    host, port = _endpoint(url)
    declared = _endpoint(os.getenv("HECATE_LOCAL_LLM_BASE_URL", ""))[0]
    # Looking a name up tells the outside world about it, so only do that for the
    # server a person declared local, or a name that has no meaning outside.
    if not host or ("." in host and host != declared and not _is_local_address(host)):
        return set()
    token = _permitted.set(frozenset({host}))
    try:
        found = {str(info[4][0]) for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
    except (OSError, UnicodeError):
        return set()
    finally:
        _permitted.reset(token)
    return found if found and all(_is_local_address(address) for address in found) else set()


def _uses_proxy(url: str) -> bool:
    parts = urlsplit(url)
    proxies = urllib.request.getproxies()
    if not (proxies.get(parts.scheme) or proxies.get("all")):
        return False
    return not urllib.request.proxy_bypass(parts.netloc)


_remote_models: Dict[tuple[str, str], bool] = {}


def _ollama_forwards(base_url: str, model: str) -> bool:
    """Whether this Ollama model runs in Ollama's cloud.

    A local Ollama server passes such models on to ollama.com, so a local
    address does not prove a local model. Their tags end in ``cloud``, and
    ``/api/show`` names the remote host if one was renamed.
    """
    if model.lower().endswith("cloud"):
        return True
    key = (base_url, model)
    if key not in _remote_models:
        request = urllib.request.Request(
            f"{base_url}/api/show",
            data=json.dumps({"model": model}).encode(),
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                shown = json.loads(response.read())
        except Exception as exc:
            raise LocalModelError(
                f"The local model could not be checked ({type(exc).__name__}). Nothing was sent to the cloud."
            ) from None
        _remote_models[key] = bool(isinstance(shown, dict) and (shown.get("remote_host") or shown.get("remote_model")))
    return _remote_models[key]


def _looks_local(provider: Any) -> bool:
    """An Ollama server on this machine or network. Any other API may forward to a cloud."""
    from hecate_agent.core.llm_provider import OllamaProvider

    return (
        isinstance(provider, OllamaProvider)
        and not provider.model.lower().endswith("cloud")
        and not _uses_proxy(provider.base_url)
        and bool(_local_addresses(provider.base_url))
    )


def local_model() -> Any:
    """The model configured for private data. Tier and provider settings do not affect it."""
    from hecate_agent.core.llm_provider import OllamaProvider, _ollama_num_ctx, _ollama_think, _ollama_timeout_sec
    from hecate_agent.core.workspace import load_workspace_env

    load_workspace_env()
    model = os.getenv("HECATE_LOCAL_LLM_MODEL", "").strip()
    if not model:
        raise LocalModelError(
            "This job is not public and no local model is set. Set HECATE_LOCAL_LLM_MODEL to an installed "
            "Ollama model, or have a person label the input public. Nothing was sent to the cloud."
        )
    url = (os.getenv("HECATE_LOCAL_LLM_BASE_URL") or os.getenv("OLLAMA_HOST") or "http://127.0.0.1:11434").strip()
    provider = OllamaProvider(
        model=model,
        base_url=url if "://" in url else f"http://{url}",
        timeout_sec=_ollama_timeout_sec({}),
        num_ctx=_ollama_num_ctx({}),
        think=_ollama_think({}),
    )
    if not _looks_local(provider):
        raise LocalModelError(
            "HECATE_LOCAL_LLM_BASE_URL and HECATE_LOCAL_LLM_MODEL must name a reachable Ollama model on this "
            "machine or network, without a proxy. Nothing was sent to the cloud."
        )
    return provider


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------


def effective_provider(provider: Any, messages: Any) -> Any:
    """The provider a call may really use: ``provider`` itself, or the local model."""
    if _cloud_allowed(messages):
        return provider
    # Private data goes to the model a person chose for it, not to whatever a tier names.
    if not os.getenv("HECATE_LOCAL_LLM_MODEL", "").strip() and _looks_local(provider):
        return provider
    chosen = local_model()
    if _looks_local(provider) and (provider.model, provider.base_url) == (chosen.model, chosen.base_url):
        return provider
    chosen.response_schema = getattr(provider, "response_schema", None)
    return chosen


def reads_whole_reports(provider: Any, text: str = "", capability: str = "") -> bool:
    """False when a call would go to a local model, which needs a long report in sections."""
    from hecate_agent.core.llm_provider import LLMProvider
    from hecate_agent.core.llm_router import LLMRouter

    if isinstance(provider, LLMRouter):
        provider = provider.provider_for(capability=capability)
    if isinstance(provider, LLMProvider):
        try:
            provider = effective_provider(provider, [{"content": text}])
        except LocalModelError:
            return False  # the call itself reports this
    return getattr(provider, "provider_name", "") != "ollama"


def guarded_model_call(complete: Callable[..., Any]) -> Callable[..., Any]:
    """Wrap a provider's ``complete`` so the data rules decide where the call goes."""

    @functools.wraps(complete)
    def wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:
        from hecate_agent.core.llm_provider import LLMReplyError

        if _calling.get() is self:  # a subclass calling its parent: still one call
            return complete(self, *args, **kwargs)
        active = _job.get()
        if active is not None:
            active.check()
        messages = kwargs.get("messages", args[0] if args else [])
        label = current_label()
        try:
            provider = effective_provider(self, messages)
            if provider is not self:
                return provider.complete(*args, **kwargs)
            label = current_label()
            local = _looks_local(self)
            # A redirect from the local server must not leave this network either.
            where = _local_addresses(self.base_url) | {_endpoint(self.base_url)[0]} if local else _ANYWHERE
            where = frozenset(where)
            if label != PUBLIC and local and _permitted_call(where, _ollama_forwards, self.base_url, self.model):
                raise LocalModelError("The local model is set to run in Ollama's cloud. Nothing was sent.")
        except LocalModelError as exc:
            _log({"event": "model_refused", "label": current_label(), "model": None, "destination": None})
            if active is not None:
                active.fail(str(exc))
            raise
        model = str(getattr(self, "model", None) or getattr(self, "model_id", "") or "unknown")
        row = {"event": "model", "label": label, "model": model, "destination": _destination(self)}
        _log({**row, "place": "local" if local else "cloud"})
        run = active.run_id if active is not None else _NO_JOB_RUN
        reservation = None if local else _reserve(self, model, run, messages, args, kwargs)
        if active is not None:
            active.used_model(model, local)
        calling = _calling.set(self)
        try:
            reply = _permitted_call(where, complete, self, *args, **kwargs)
            cost = 0.0 if local else float(getattr(reply, "cost_usd", 0.0) or 0.0)
            if reservation is not None:
                run_cost.settle(reservation, cost)
            _log(
                {
                    **row,
                    "event": "model_done",
                    "input_tokens": getattr(reply, "input_tokens", None),
                    "output_tokens": getattr(reply, "output_tokens", None),
                    "cost_usd": cost,
                    "run": run,
                    "run_cost_usd": 0.0 if local else run_cost.spent(run),
                }
            )
            return reply
        except Exception as exc:
            # None: the call may have been billed, so its reservation stays.
            billed = getattr(exc, "cost_usd", 0.0 if local or _was_rejected(exc) else None)
            if reservation is not None and billed is not None:
                run_cost.settle(reservation, billed)
            _log({**row, "event": "model_failed", "error": type(exc).__name__, "cost_usd": billed, "run": run})
            # A cut-off or declined reply came from a working model: the caller can ask for less.
            if not local or label == PUBLIC or isinstance(exc, LLMReplyError):
                raise
            # Do not repeat the provider's message: it can quote the prompt.
            reason = f"The local model failed ({type(exc).__name__}). Nothing was sent to the cloud."
            if active is not None:
                active.fail(reason)
            raise LocalModelError(reason) from exc
        finally:
            _calling.reset(calling)

    return wrapper


#: Work outside any job still counts toward one run.
_NO_JOB_RUN = run_cost.new_run_id()


def _reserve(provider: Any, model: str, run: str, messages: Any, args: Any, kwargs: Any) -> int:
    """Set aside the most this call could cost, or stop the job at its cap."""
    asked = int(kwargs.get("max_tokens", args[1] if len(args) > 1 else 4096))
    limit = getattr(provider, "output_limit", None)
    most = run_cost.worst_case(model, messages or [], limit(asked) if limit else asked)
    try:
        return run_cost.reserve(run, most)
    except CostCapError as exc:
        active = _job.get()
        _log({"event": "model_refused", "label": current_label(), "model": model, "destination": None, "run": run})
        if active is not None:
            active.fail(str(exc), CostCapError.__name__)
        raise


def _was_rejected(exc: BaseException) -> bool:
    """The service answered with an error, or was never reached, so nothing was billed."""
    from hecate_agent.core.llm_provider import CircuitBreakerOpenError

    return isinstance(getattr(exc, "status_code", None), int) or isinstance(exc, (CircuitBreakerOpenError, ImportError))


def _destination(provider: Any) -> str:
    url = getattr(provider, "base_url", None)
    if url:
        host, port = _endpoint(str(url))
        return f"{host}:{port}"
    name = str(getattr(provider, "provider_name", "unknown"))
    return f"{name}:{getattr(provider, 'region', None) or str(getattr(provider, 'model', '')).split('/', 1)[0]}"


def outside_allowed() -> bool:
    return current_label() == PUBLIC


def require_outside(service: str) -> None:
    """Refuse an outside service unless the job is public. Cloud approval does not change this."""
    label = current_label()
    allowed = label == PUBLIC
    _log({"event": "service", "label": label, "model": None, "destination": service, "allowed": allowed})
    if not allowed:
        raise DataRuleError(f"This job is {label}, so {service} was not contacted. A person can label its input public.")


def _permitted_call(where: frozenset[str], fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    token = _permitted.set(where)
    try:
        return fn(*args, **kwargs)
    finally:
        _permitted.reset(token)


@contextmanager
def client_system(returns_results: bool = True) -> Iterator[None]:
    """The client's own SIEM or lab, as configured in their workspace.

    It is where the client's data already lives, so it is not an outside
    service. Results that come back make the job restricted.
    """
    token = _permitted.set(_ANYWHERE)
    try:
        yield
    finally:
        _permitted.reset(token)
        if returns_results:
            include(RESTRICTED, "results from the client's own systems")


# ---------------------------------------------------------------------------
# Network backstop
# ---------------------------------------------------------------------------

_guard_lock = threading.Lock()
_guard_installed = False


def install_network_guard() -> None:
    """Refuse outside connections from non-public jobs. Cannot be removed once installed."""
    global _guard_installed
    with _guard_lock:
        if not _guard_installed:
            sys.addaudithook(_audit)
            _guard_installed = True


def _audit(event: str, args: tuple[Any, ...]) -> None:
    # This runs for every audit event in the process, so leave early.
    if not event.startswith("socket."):
        return
    active = _job.get()
    permitted = _permitted.get()
    if active is None or active.label == PUBLIC or "*" in permitted:
        return
    if event in ("socket.getaddrinfo", "socket.gethostbyname"):
        host = args[0]
        if host is None:
            return
        name = host.decode("ascii", "replace") if isinstance(host, (bytes, bytearray)) else str(host)
        allowed = name.lower() == "localhost" or name.lower() in permitted or _is_loopback(name)
    elif event in ("socket.connect", "socket.sendto", "socket.sendmsg"):
        address = args[1]
        if not isinstance(address, tuple) or not address:
            return  # a Unix socket, or an already connected one
        name = str(address[0])
        allowed = name in permitted or _is_loopback(name)
    else:
        return
    if not allowed:
        raise DataRuleError(f"This job is {active.label}, so a connection outside this machine was refused.")


def _is_loopback(value: str) -> bool:
    try:
        return ipaddress.ip_address(value.split("%", 1)[0]).is_loopback
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Log
# ---------------------------------------------------------------------------

_log_lock = threading.Lock()


def _log(row: Dict[str, Any], workspace: Optional[Path] = None) -> None:
    """Append label, model and destination. Never the content of a call."""
    logger.info("data rules: %s", " ".join(f"{key}={value}" for key, value in row.items()))
    root = workspace or (Path(os.environ["HECATE_WORKSPACE"]) if os.environ.get("HECATE_WORKSPACE") else None)
    if root is None or not root.is_dir():
        return
    try:
        target = root / CALLS_FILE
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        line = json.dumps({"ts": round(time.time(), 3), **row}) + "\n"
        with _log_lock, open(target, "a", encoding="utf-8") as handle:
            handle.write(line)
    except OSError as exc:
        logger.warning("Could not write %s: %s", CALLS_FILE, exc)

"""One data-rules scenario, run in its own process by ``test_no_outside_calls``.

Prints JSON: what the code under test did, plus every address Python tried to
reach after the data rules had their say. The recorder is an audit hook added
*after* the one the rules install, so an address it sees is an address that
would really have been contacted. The recorder then stops it, so even a broken
rule cannot reach the internet from this test.
"""

from __future__ import annotations

import http.server
import json
import os
import socketserver
import sys
import threading
from pathlib import Path

reached: list[str] = []
served: list[str] = []


class LocalModel(http.server.BaseHTTPRequestHandler):
    """A stand-in for Ollama on the loopback interface."""

    status = 200

    def do_POST(self) -> None:  # noqa: N802
        self.rfile.read(int(self.headers["Content-Length"]))
        if self.path.endswith("/api/show"):
            self._reply(200, {"details": {}})
            return
        served.append(self.path)
        self._reply(self.status, {"message": {"content": "local reply"}, "eval_count": 1})

    def _reply(self, status: int, body: dict) -> None:
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args: object) -> None:
        pass


class Server(http.server.ThreadingHTTPServer):
    def server_bind(self) -> None:
        # HTTPServer also looks up its own host name here, which takes 35 s on macOS runners.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


def record(event: str, args: tuple) -> None:
    if event == "socket.getaddrinfo":
        host = args[0]
    elif event in ("socket.connect", "socket.sendto"):
        host = args[1][0] if isinstance(args[1], tuple) else ""
    else:
        return
    if isinstance(host, bytes):
        host = host.decode()
    if host and host not in ("127.0.0.1", "localhost", "::1"):
        reached.append(host)
        raise ConnectionRefusedError(f"test recorder stopped {host}")


def attempt(fn) -> str:  # noqa: ANN001
    try:
        result = fn()
        return f"ok:{getattr(result, 'text', '')}"
    except Exception as exc:
        return type(exc).__name__


def main(name: str, label: str) -> dict:
    server = Server(("127.0.0.1", 0), LocalModel)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    if name.startswith("local_fails"):
        LocalModel.status = 500
    os.environ.update(
        HECATE_LOCAL_LLM_BASE_URL=f"http://127.0.0.1:{server.server_port}",
        HECATE_LOCAL_LLM_MODEL="test-local",
        # Everything an operator could set to point a tier at a cloud model.
        HECATE_LLM_PROVIDER="openai",
        HECATE_LLM_BASE_URL="http://cloud.example/v1",
        HECATE_LLM_SIMPLE_PROVIDER="ollama",
        HECATE_LLM_SIMPLE_BASE_URL="http://ollama.example",
        HECATE_LLM_SIMPLE_MODEL="far-away",
        HECATE_LLM_COMPLEX_PROVIDER="ollama",
        HECATE_LLM_COMPLEX_BASE_URL="http://cloud.example",
        HECATE_LLM_COMPLEX_MODEL="big-cloud",
        TAVILY_API_KEY="test-key-not-real",
        VIRUSTOTAL_API_KEY="test-key-not-real",
    )

    from hecate_agent.core import data_rules

    data_rules.install_network_guard()
    sys.addaudithook(record)

    from hecate_agent.core.llm_escalate import complete_with_escalation
    from hecate_agent.core.llm_router import create_router

    messages = [{"role": "user", "content": "a client report"}]
    out: dict = {}

    def model() -> object:
        return create_router().complete(messages, capability="source_extraction")

    def work() -> None:
        if name in ("model", "local_fails"):
            out["model"] = attempt(model)
        elif name in ("escalation", "local_fails_escalation"):
            out["model"] = attempt(
                lambda: complete_with_escalation(
                    create_router(), messages, validate=lambda _t: False, capability="source_extraction"
                )[0]
            )
        elif name == "retry":
            from hecate_agent.agents.llm.hypothesis_generator import HypothesisGeneratorAgent

            agent = HypothesisGeneratorAgent(llm_enabled=True)
            out["model"] = attempt(
                lambda: agent._call_llm_with_retry(
                    "x", lambda _t: "never valid", max_retries=2, backoff_base_sec=0, capability="source_extraction"
                )
            )
        elif name == "threads":
            from hecate_agent.core.data_rules import LabelledThreadPoolExecutor

            with LabelledThreadPoolExecutor(max_workers=2) as pool:
                out["model"] = pool.submit(attempt, model).result()
                out["raw"] = pool.submit(attempt, raw_http).result()
        elif name == "services":
            from hecate_agent.core.source_evidence import fetch_page_text
            from hecate_agent.core.web_search import TavilySearchClient
            from hecate_agent.orchestrator.enrichment import generate_enrichment_summary

            out["search"] = attempt(lambda: TavilySearchClient(cache_enabled=False).search("client thing"))
            out["fetch"] = attempt(lambda: fetch_page_text("https://client.example/report"))
            from hecate_agent.core.source_evidence import extract_source_evidence

            out["evidence"] = extract_source_evidence("https://client.example/report").error
            out["enrich"] = attempt(lambda: generate_enrichment_summary("seen at 198.51.100.7 and evil.example"))
        elif name == "raw_http":
            out["raw"] = attempt(raw_http)
            out["udp"] = attempt(raw_udp)

    try:
        if label == "none":
            work()
        else:
            with data_rules.job(label) as job:
                work()
            out["job"] = job.summary()
    except Exception as exc:
        out["job_error"] = type(exc).__name__
    out.update(reached=reached, served=len(served))
    log = Path(os.environ["HECATE_WORKSPACE"], ".hecate", "data-calls.jsonl")
    out["log"] = log.read_text().splitlines() if log.exists() else []
    return out


def raw_http() -> object:
    import httpx

    return httpx.get("https://unknown-service.example/")


def raw_udp() -> object:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        return sock.sendto(b"x", ("198.51.100.9", 53))


if __name__ == "__main__":
    print(json.dumps(main(sys.argv[1], sys.argv[2])))

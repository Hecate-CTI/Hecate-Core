"""Loaded by every Python process of a comparison run: refuse to look up any host but the model's."""

import os
import socket

_ALLOWED = set(filter(None, os.environ.get("HECATE_COMPARE_HOSTS", "").split(",")))
_LOG = os.environ.get("HECATE_COMPARE_REFUSED", "")
_real = socket.getaddrinfo


def _lookup(host, *args, **kwargs):  # type: ignore[no-untyped-def]
    name = host.decode() if isinstance(host, bytes) else str(host)
    if name not in _ALLOWED:
        if _LOG:
            with open(_LOG, "a", encoding="utf-8") as log:
                log.write(name + "\n")
        raise socket.gaierror(f"{name} is not allowed in this comparison")
    return _real(host, *args, **kwargs)


if _ALLOWED:
    socket.getaddrinfo = _lookup

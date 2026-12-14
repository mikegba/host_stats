"""Shared HTTP loopback test harness and socket-sandbox fallback helpers."""

from __future__ import annotations

import contextlib
import http.client
import io
import queue
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, Dict, Iterator, Optional, Tuple, Type

_LOOPBACK_PROBE: Optional[bool] = None

# Socket/connection error prefixes produced by _http_json when no pmproxy is listening.
_CONNECTION_FAILURE_PREFIXES = (
    "ConnectionRefusedError:",
    "ConnectionResetError:",
    "ConnectionAbortedError:",
    "TimeoutError:",
    "PermissionError:",
    "OSError:",
    "socket.timeout:",
    "URLError:",
    "not polled yet",
)


def can_connect_loopback() -> bool:
    """Return True if the OS environment permits a TCP loopback connect()."""
    global _LOOPBACK_PROBE
    if _LOOPBACK_PROBE is not None:
        return _LOOPBACK_PROBE
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        cli = socket.create_connection(("127.0.0.1", port), timeout=1.0)
        cli.close()
        _LOOPBACK_PROBE = True
    except OSError:
        _LOOPBACK_PROBE = False
    finally:
        srv.close()
    return _LOOPBACK_PROBE


def is_connection_failure(error: Optional[str]) -> bool:
    """True when a pmproxy unreachable error is a transport/connect failure, not an HTTP/reply error."""
    if not error:
        return True
    return error.startswith(_CONNECTION_FAILURE_PREFIXES)


class _QueueStream(io.RawIOBase):
    """Unidirectional byte stream backed by a Queue for in-process HTTP socket emulation."""

    def __init__(self, q: "queue.Queue[Optional[bytes]]", timeout: float = 5.0) -> None:
        self._q = q
        self._buf = bytearray()
        self._closed_eof = False
        self.timeout = timeout

    def readable(self) -> bool:
        return True

    def writable(self) -> bool:
        return True

    def write(self, b: bytes | bytearray | memoryview) -> int:
        data = bytes(b)
        if data:
            self._q.put(data)
        return len(data)

    def readinto(self, b: bytearray | memoryview) -> int:
        while not self._buf and not self._closed_eof:
            try:
                chunk = self._q.get(timeout=self.timeout)
            except queue.Empty as exc:
                raise TimeoutError("timed out reading from in-memory HTTP socket") from exc
            if chunk is None:
                self._closed_eof = True
                break
            self._buf.extend(chunk)
        if not self._buf:
            return 0
        n = min(len(b), len(self._buf))
        b[:n] = self._buf[:n]
        del self._buf[:n]
        return n

    def close_write(self) -> None:
        self._q.put(None)


class _InMemorySocket:
    """Minimal socket-compatible endpoint pairing http.client with BaseHTTPRequestHandler."""

    def __init__(self, rstream: _QueueStream, wstream: _QueueStream) -> None:
        self._r = rstream
        self._w = wstream

    def makefile(self, mode: str = "rb", buffering: int = -1, **_kwargs: object) -> io.IOBase:
        if "r" in mode:
            return io.BufferedReader(self._r)
        return io.BufferedWriter(self._w)

    def sendall(self, data: bytes) -> None:
        self._w.write(data)

    def send(self, data: bytes) -> int:
        return self._w.write(data)

    def recv(self, bufsize: int) -> bytes:
        buf = bytearray(bufsize)
        n = self._r.readinto(buf)
        return bytes(buf[:n])

    def recv_into(self, buffer: bytearray | memoryview, nbytes: int = 0) -> int:
        view = memoryview(buffer)
        if nbytes:
            view = view[:nbytes]
        return self._r.readinto(view)

    def settimeout(self, timeout: Optional[float]) -> None:
        if timeout is not None:
            self._r.timeout = timeout

    def shutdown(self, _how: int) -> None:
        self._w.close_write()

    def close(self) -> None:
        self._w.close_write()


_REGISTRY_LOCK = threading.Lock()
_IN_MEMORY_SERVERS: Dict[int, ThreadingHTTPServer] = {}
_SILENT_PORTS: set[int] = set()


def _connect_with_in_memory_fallback(orig_connect: Callable[[http.client.HTTPConnection], None]):
    def _wrapped(self: http.client.HTTPConnection) -> None:
        try:
            orig_connect(self)
            return
        except PermissionError:
            port = int(self.port)
            with _REGISTRY_LOCK:
                srv = _IN_MEMORY_SERVERS.get(port)
                is_silent = port in _SILENT_PORTS
            if srv is None and not is_silent:
                raise
            c2s: "queue.Queue[Optional[bytes]]" = queue.Queue()
            s2c: "queue.Queue[Optional[bytes]]" = queue.Queue()
            timeout = self.timeout if isinstance(self.timeout, (int, float)) and self.timeout > 0 else 5.0
            cli_sock = _InMemorySocket(_QueueStream(s2c, timeout=timeout), _QueueStream(c2s, timeout=timeout))
            srv_sock = _InMemorySocket(_QueueStream(c2s, timeout=timeout), _QueueStream(s2c, timeout=timeout))
            self.sock = cli_sock
            if is_silent:
                return

            def _serve() -> None:
                try:
                    assert srv is not None
                    srv.finish_request(srv_sock, ("127.0.0.1", 54321))
                except Exception:
                    pass
                finally:
                    srv_sock.close()

            threading.Thread(target=_serve, daemon=True).start()

    return _wrapped


http.client.HTTPConnection.connect = _connect_with_in_memory_fallback(http.client.HTTPConnection.connect)  # type: ignore[method-assign]


def register_silent_port(port: int) -> None:
    with _REGISTRY_LOCK:
        _SILENT_PORTS.add(int(port))


def unregister_silent_port(port: int) -> None:
    with _REGISTRY_LOCK:
        _SILENT_PORTS.discard(int(port))


def register_in_memory_server(srv: ThreadingHTTPServer) -> ThreadingHTTPServer:
    with _REGISTRY_LOCK:
        _IN_MEMORY_SERVERS[int(srv.server_address[1])] = srv
    return srv


def unregister_in_memory_server(srv: ThreadingHTTPServer) -> None:
    with _REGISTRY_LOCK:
        _IN_MEMORY_SERVERS.pop(int(srv.server_address[1]), None)


@contextlib.contextmanager
def loopback_http_server(
    handler_cls: Type[BaseHTTPRequestHandler],
    server_cls: Type[ThreadingHTTPServer] = ThreadingHTTPServer,
    bind: Tuple[str, int] = ("127.0.0.1", 0),
) -> Iterator[ThreadingHTTPServer]:
    """Start an ephemeral loopback HTTP server and register in-memory fallback for WinError 10013."""
    srv = server_cls(bind, handler_cls)
    register_in_memory_server(srv)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield srv
    finally:
        unregister_in_memory_server(srv)
        srv.shutdown()
        srv.server_close()

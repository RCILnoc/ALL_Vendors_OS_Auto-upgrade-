"""Pure-Python RFC 854 Telnet client (safe for Python 3.13/3.14+ without telnetlib)."""

from __future__ import annotations

import re
import socket
from types import TracebackType
from typing import List, Optional, Type

# Telnet protocol constants (RFC 854)
IAC = 255
DONT = 254
DO = 253
WONT = 252
WILL = 251
SB = 250
SE = 240

ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


class TelnetConnectionError(Exception):
    """Raised when a TCP/Telnet connection cannot be established or drops."""


class TelnetTimeoutError(Exception):
    """Raised when connecting or waiting for router output exceeds timeout."""


class TelnetClient:
    """Raw TCP socket Telnet client with IAC negotiation refusal and ANSI cleanup."""

    def __init__(self, host: str, port: int = 23, timeout: float = 10.0) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self._sock: Optional[socket.socket] = None
        self._in_subnegotiation = False
        self._pending_iac = b""

    def __enter__(self) -> TelnetClient:
        self.connect()
        return self

    def __exit__(
        self,
        exc_type: Optional[Type[BaseException]],
        exc: Optional[BaseException],
        tb: Optional[TracebackType],
    ) -> None:
        self.close()

    @property
    def is_connected(self) -> bool:
        return self._sock is not None

    def connect(self) -> None:
        try:
            sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
            sock.settimeout(0.25)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                if hasattr(socket, "SIO_KEEPALIVE_VALS"):
                    sock.ioctl(socket.SIO_KEEPALIVE_VALS, (1, 30000, 10000))
            except OSError:
                pass
            self._sock = sock
            self._in_subnegotiation = False
            self._pending_iac = b""
        except socket.timeout as exc:
            raise TelnetTimeoutError(
                f"Telnet connection timeout to {self.host}:{self.port} after {self.timeout:.1f}s"
            ) from exc
        except OSError as exc:
            raise TelnetConnectionError(
                f"Failed to connect to {self.host}:{self.port}: {exc}"
            ) from exc

    def close(self) -> None:
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass

    def send_raw(self, data: bytes) -> None:
        if self._sock is None:
            raise TelnetConnectionError("Cannot send data: Telnet socket is closed.")
        try:
            self._sock.sendall(data)
        except OSError as exc:
            raise TelnetConnectionError(f"Connection lost while sending data: {exc}") from exc

    def send_line(self, line: str) -> None:
        self.send_raw((line + "\r\n").encode("ascii", errors="replace"))

    def send_space(self) -> None:
        self.send_raw(b" ")

    def read_available(self) -> str:
        """Read currently available bytes, strip IAC/ANSI controls, return normalized text."""
        if self._sock is None:
            raise TelnetConnectionError("Cannot read: Telnet socket is closed.")

        chunks: List[bytes] = []
        while True:
            try:
                data = self._sock.recv(4096)
                if not data:
                    if not chunks:
                        raise TelnetConnectionError("Remote router closed the Telnet connection.")
                    break
                chunks.append(data)
                if len(data) < 4096:
                    break
            except socket.timeout:
                break
            except OSError as exc:
                raise TelnetConnectionError(f"Telnet read error: {exc}") from exc

        if not chunks:
            return ""

        raw = self._pending_iac + b"".join(chunks)
        self._pending_iac = b""
        cleaned = self._process_iac(raw)
        text = cleaned.decode("utf-8", errors="replace")
        text = ANSI_CSI_RE.sub("", text)
        text = text.replace("\x00", "").replace("\x08", "")
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        return text

    def _process_iac(self, data: bytes) -> bytes:
        """Strip Telnet IAC negotiation bytes and refuse options (DO->WONT, WILL->DONT)."""
        out = bytearray()
        i = 0
        n = len(data)
        while i < n:
            b = data[i]
            if self._in_subnegotiation:
                if b == IAC:
                    if i + 1 >= n:
                        self._pending_iac = data[i:]
                        break
                    if data[i + 1] == SE:
                        self._in_subnegotiation = False
                        i += 2
                        continue
                i += 1
                continue

            if b == IAC:
                if i + 1 >= n:
                    self._pending_iac = data[i:]
                    break
                cmd = data[i + 1]
                if cmd == IAC:
                    out.append(IAC)
                    i += 2
                elif cmd in (DO, DONT, WILL, WONT):
                    if i + 2 >= n:
                        self._pending_iac = data[i:]
                        break
                    opt = data[i + 2]
                    if cmd == DO:
                        self.send_raw(bytes([IAC, WONT, opt]))
                    elif cmd == WILL:
                        self.send_raw(bytes([IAC, DONT, opt]))
                    i += 3
                elif cmd == SB:
                    self._in_subnegotiation = True
                    i += 2
                else:
                    i += 2
            else:
                out.append(b)
                i += 1
        return bytes(out)

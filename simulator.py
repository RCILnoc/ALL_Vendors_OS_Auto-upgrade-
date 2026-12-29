"""Built-in local mock LER Telnet server mirroring CYI-LER-112 CLI behavior."""

from __future__ import annotations

import re
import socket
import threading
import time
from typing import Dict, Optional

from parsers import extract_command_slot, extract_target_version

IAC = bytes([255])
DO = bytes([253])
WILL = bytes([251])
ECHO = bytes([1])
SGA = bytes([3])


class LocalMockLERServer:
    """
    Runs a lightweight local TCP Telnet server reproducing the CYI-LER-112 upgrade
    dialogue (Login -> EN -> $-scrolled FTP download -> sh startup -> write [y/n])
    so the desktop app can exercise its real Telnet engine safely on localhost.
    """

    def __init__(
        self,
        hostname: str = "CYI-LER-112",
        dot_chunks: int = 4,
        dot_delay: float = 0.08,
        initial_version: str = "10.4.82_20260422",
        write_confirm: bool = True,
        vendor_mode: str = "ler",
        use_enable: bool = True,
    ) -> None:
        self.hostname = hostname
        self.dot_chunks = dot_chunks
        self.dot_delay = dot_delay
        self.initial_version = initial_version
        self.write_confirm = write_confirm
        self.vendor_mode = vendor_mode
        self.use_enable = use_enable
        self._slot_next: Dict[int, str] = {7: initial_version, 8: initial_version}
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self.port: int = 0

    def __enter__(self) -> LocalMockLERServer:
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()

    def start(self) -> int:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(4)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        self._stop.set()
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=2.0)

    def _serve(self) -> None:
        while not self._stop.is_set() and self._sock is not None:
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(conn,), daemon=True).start()

    @staticmethod
    def _strip_iac(data: bytes) -> bytes:
        out = bytearray()
        i = 0
        n = len(data)
        while i < n:
            if data[i] == 255 and i + 2 < n:
                i += 3
            else:
                out.append(data[i])
                i += 1
        return bytes(out)

    def _recv_line(self, conn: socket.socket, buf: bytearray) -> Optional[str]:
        while not self._stop.is_set():
            nl = buf.find(b"\n")
            if nl != -1:
                raw_line = bytes(buf[:nl])
                del buf[: nl + 1]
                return raw_line.decode("utf-8", errors="replace").strip("\r")
            try:
                chunk = conn.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                return None
            if not chunk:
                return None
            buf.extend(self._strip_iac(chunk))
        return None

    @staticmethod
    def _send(conn: socket.socket, text: str) -> None:
        conn.sendall(text.encode("utf-8"))

    def _handle_client(self, conn: socket.socket) -> None:
        conn.settimeout(0.2)
        buf = bytearray()
        try:
            conn.sendall(IAC + WILL + ECHO + IAC + WILL + SGA + IAC + DO + SGA)
            self._send(conn, "Login:")
            user = self._recv_line(conn, buf)
            if user is None:
                return
            self._send(conn, f"{user}\r\nPassword:")
            pwd = self._recv_line(conn, buf)
            if pwd is None:
                return

            if not self.use_enable:
                self._send(conn, f"\r\n{self.hostname}#")
            else:
                self._send(conn, f"\r\n{self.hostname}>")
                while not self._stop.is_set():
                    cmd = self._recv_line(conn, buf)
                    if cmd is None:
                        return
                    if not cmd.strip():
                        self._send(conn, f"\r\n{self.hostname}>")
                        continue
                    is_enable = (
                        cmd.strip().upper() in ("EN", "ENABLE", "SUPER")
                        if self.vendor_mode == "ler"
                        else bool(cmd.strip())
                    )
                    if is_enable:
                        self._send(conn, f"{cmd}\r\nPassword:")
                        en_pwd = self._recv_line(conn, buf)
                        if en_pwd is None:
                            return
                        self._send(conn, f"\r\n{self.hostname}#")
                        break
                    self._send(conn, f"{cmd}\r\n% Unknown command\r\n{self.hostname}>")

            while not self._stop.is_set():
                cmd = self._recv_line(conn, buf)
                if cmd is None:
                    return
                stripped = cmd.strip()
                if not stripped:
                    self._send(conn, f"\r\n{self.hostname}#")
                    continue
                low = stripped.lower()
                if low in ("exit", "quit"):
                    return
                if self.vendor_mode == "generic":
                    if low.startswith(("show ", "sh ", "display ", "dir", "/system")):
                        self._send(
                            conn,
                            f"{stripped}\r\nSoftware Version: 12.4.5-sim\r\nStatus: Verified OK\r\n{self.hostname}#",
                        )
                    elif low in ("write", "wr", "write memory", "save", "copy running-config startup-config", "admin save"):
                        self._handle_save(conn, buf, stripped)
                    else:
                        self._handle_generic_upgrade(conn, buf, stripped)
                    continue

                if low.startswith("download system ftp"):
                    self._handle_download(conn, stripped)
                elif low.startswith("sh startup slot"):
                    self._handle_sh_startup(conn, stripped)
                elif low in ("write", "save", "copy running-config startup-config"):
                    self._handle_save(conn, buf, stripped)
                else:
                    self._send(conn, f"{stripped}\r\n% Invalid command\r\n{self.hostname}#")
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _handle_download(self, conn: socket.socket, cmd: str) -> None:
        # Reproduce 80-col '$' wrapped echo split at \r<hostname>#
        if "#" in cmd and len(cmd) > 36:
            self._send(conn, f"{self.hostname}#{cmd[:36]}")
            time.sleep(0.04)
            self._send(conn, f"\r{self.hostname}#")
            time.sleep(0.04)
            self._send(conn, f"${cmd[36:]}\r\n")
        else:
            self._send(conn, f"{cmd}\r\n")

        self._send(conn, "Waiting...\r\nStart ...\r\nGetting source file from server ..\r\n")
        for _ in range(self.dot_chunks):
            if self._stop.is_set():
                return
            self._send(conn, "." * 20)
            time.sleep(self.dot_delay)

        self._send(conn, "\r\nWriting file ")
        time.sleep(0.04)
        self._send(conn, "..........\r\nSet successfully\r\n\r\n")
        self._send(
            conn,
            'WARNING:download system success, "boot [slot X] next-startup" may needed\r\n',
        )

        slot = extract_command_slot(cmd)
        target_ver = extract_target_version(cmd) or "10.4.83"
        if slot is not None:
            new_ver = target_ver if "_" in target_ver else f"{target_ver}_20260610"
            self._slot_next[slot] = new_ver

        self._send(conn, f"{self.hostname}#")

    def _handle_sh_startup(self, conn: socket.socket, cmd: str) -> None:
        match = re.search(r"slot\s+(\d+)", cmd, re.IGNORECASE)
        slot = int(match.group(1)) if match else 7
        next_ver = self._slot_next.get(slot, self.initial_version)
        self._send(conn, f"{cmd}\r\n")
        output = (
            f"SlotId           : {slot}\r\n"
            "                 version              filelength          comments\r\n"
            f"  system1        : {self.initial_version}   183317535           current\r\n"
            f"  system2        : {next_ver}   183365625           nextstartup\r\n"
            "  bootrom        : 1.2.4\r\n"
            f"{self.hostname}#"
        )
        self._send(conn, output)

    def _handle_save(self, conn: socket.socket, buf: bytearray, cmd: str) -> None:
        self._send(conn, f"{cmd}\r\n")
        if self.write_confirm:
            self._send(conn, "Save current configuration to flash? [y/n]: ")
            ans = self._recv_line(conn, buf)
            if ans is None or ans.lower() not in ("y", "yes"):
                self._send(conn, f"\r\nAborted.\r\n{self.hostname}#")
                return
        self._send(conn, f"\r\nBuilding configuration...\r\n[OK]\r\n{self.hostname}#")

    def _handle_generic_upgrade(self, conn: socket.socket, buf: bytearray, cmd: str) -> None:
        self._send(conn, f"{cmd}\r\nStarting transfer...\r\n")
        for _ in range(self.dot_chunks):
            if self._stop.is_set():
                return
            self._send(conn, "....")
            time.sleep(self.dot_delay)
        self._send(conn, "\r\nProceed with install? [y/n]: ")
        ans = self._recv_line(conn, buf)
        if ans is None or ans.strip().lower() not in ("y", "yes", ""):
            self._send(conn, f"\r\nAborted.\r\n{self.hostname}#")
            return
        self._send(conn, f"\r\nCopy complete. Upgrade staged successfully.\r\n{self.hostname}#")

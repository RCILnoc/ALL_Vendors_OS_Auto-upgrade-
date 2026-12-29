"""Local TCP mock Telnet LER router reproducing CYI-LER-112 CLI behavior."""

from __future__ import annotations

import re
import socket
import threading
import time
from typing import List, Optional


IAC = bytes([255])
DO = bytes([253])
WILL = bytes([251])
ECHO = bytes([1])
SGA = bytes([3])


class MockTelnetRouter:
    """
    Threaded mock Telnet server for integration tests.

    Supported fault_mode values:
      - None: normal happy path
      - "bad_login": rejects login password
      - "bad_enable": rejects enable password
      - "download_fail": fails first download command
      - "stall_download": hangs mid-transfer without sending data
      - "split_hash_echo": splits command echo right after 'upg4Ftp#' with delay
    """

    def __init__(
        self,
        hostname: str = "CYI-LER-112",
        login_id: str = "tele.mayuri.k",
        login_password: str = "LoginPass!1",
        enable_password: str = "EnablePass!2",
        fault_mode: Optional[str] = None,
        dot_chunks: int = 3,
        dot_delay: float = 0.05,
        write_confirm: bool = True,
        send_iac: bool = True,
        already_upgraded: bool = False,
        fail_first_download_only: bool = False,
        scrolled_echo: bool = False,
        skip_slot_update: bool = False,
        no_echo_save: bool = False,
        host: str = "127.0.0.1",
        bind_port: int = 0,
        prompt_style: str = "standard",
        no_enable_required: bool = False,
        generic_commands: bool = False,
        confirm_on_download: bool = False,
        ask_reboot_on_download: bool = False,
    ) -> None:
        self.hostname = hostname
        self.login_id = login_id
        self.login_password = login_password
        self.enable_password = enable_password
        self.fault_mode = fault_mode
        self.dot_chunks = dot_chunks
        self.dot_delay = dot_delay
        self.write_confirm = write_confirm
        self.send_iac = send_iac
        self.already_upgraded = already_upgraded
        self.fail_first_download_only = fail_first_download_only
        self.scrolled_echo = scrolled_echo
        self.skip_slot_update = skip_slot_update
        self.no_echo_save = no_echo_save
        self.host = host
        self.bind_port = bind_port
        self.prompt_style = prompt_style
        self.no_enable_required = no_enable_required
        self.generic_commands = generic_commands
        self.confirm_on_download = confirm_on_download
        self.ask_reboot_on_download = ask_reboot_on_download
        self.reboot_prompt_answer: Optional[str] = None

        self._download_attempts = 0
        self._slot_next = {
            7: "10.4.83_20260610" if already_upgraded else "10.4.82_20260422",
            8: "10.4.83_20260610" if already_upgraded else "10.4.82_20260422",
        }
        self.received_commands: List[str] = []
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self.port: int = 0

    def __enter__(self) -> MockTelnetRouter:
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()

    def start(self) -> int:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.bind_port))
        self._sock.listen(8)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread:
            self._thread.join(timeout=2.0)

    def _serve(self) -> None:
        while not self._stop.is_set() and self._sock:
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_client, args=(conn,), daemon=True)
            t.start()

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

    def _send(self, conn: socket.socket, text: str) -> None:
        conn.sendall(text.encode("utf-8"))

    def _user_prompt(self) -> str:
        if self.prompt_style == "huawei":
            return f"<{self.hostname}>"
        if self.prompt_style == "juniper":
            return f"admin@{self.hostname}>"
        if self.prompt_style == "mikrotik":
            return f"[admin@{self.hostname}] >"
        if self.prompt_style == "nokia":
            return f"A:{self.hostname}#"
        return f"{self.hostname}>"

    def _exec_prompt(self) -> str:
        if self.prompt_style == "huawei":
            return f"<{self.hostname}>" if self.no_enable_required else f"[{self.hostname}]"
        if self.prompt_style == "juniper":
            return f"admin@{self.hostname}>"
        if self.prompt_style == "mikrotik":
            return f"[admin@{self.hostname}] >"
        if self.prompt_style == "nokia":
            return f"*A:{self.hostname}#"
        if self.no_enable_required:
            return f"{self.hostname}>"
        return f"{self.hostname}#"

    def _handle_client(self, conn: socket.socket) -> None:
        conn.settimeout(0.2)
        buf = bytearray()
        try:
            if self.send_iac:
                conn.sendall(IAC + WILL + ECHO + IAC + WILL + SGA + IAC + DO + SGA)
            self._send(conn, "Login:")
            user = self._recv_line(conn, buf)
            if user is None:
                return
            self._send(conn, f"{user}\r\nPassword:")
            pwd = self._recv_line(conn, buf)
            if pwd is None:
                return
            if self.fault_mode == "bad_login" or user != self.login_id or pwd != self.login_password:
                self._send(conn, "\r\n% Authentication failed\r\nLogin:")
                return

            if self.no_enable_required or self.prompt_style == "nokia":
                self._send(conn, f"\r\n{self._exec_prompt()}")
            else:
                self._send(conn, f"\r\n{self._user_prompt()}")
                while not self._stop.is_set():
                    cmd = self._recv_line(conn, buf)
                    if cmd is None:
                        return
                    if not cmd.strip():
                        self._send(conn, f"\r\n{self._user_prompt()}")
                        continue
                    self.received_commands.append(cmd)
                    if cmd.strip().upper() in ("EN", "ENABLE", "SUPER"):
                        self._send(conn, f"{cmd}\r\nPassword:")
                        en_pwd = self._recv_line(conn, buf)
                        if en_pwd is None:
                            return
                        if self.fault_mode == "bad_enable" or en_pwd != self.enable_password:
                            self._send(conn, f"\r\n% Bad secrets\r\n{self._user_prompt()}")
                            continue
                        self._send(conn, f"\r\n{self._exec_prompt()}")
                        break
                    else:
                        self._send(conn, f"{cmd}\r\n% Unknown command\r\n{self._user_prompt()}")

            active_prompt = self._exec_prompt()
            while not self._stop.is_set():
                cmd = self._recv_line(conn, buf)
                if cmd is None:
                    return
                stripped = cmd.strip()
                if not stripped:
                    self._send(conn, f"\r\n{active_prompt}")
                    continue
                self.received_commands.append(stripped)

                low = stripped.lower()
                if low in ("exit", "quit"):
                    return
                if self.generic_commands:
                    if low.startswith(("show ", "sh ", "display ", "/system")):
                        self._send(conn, f"{stripped}\r\nSoftware Version: 16.12.4\r\n0 errors found\r\n{active_prompt}")
                    elif low in ("write", "wr", "write memory", "save", "copy running-config startup-config", "admin save"):
                        self._handle_save(conn, buf, stripped, prompt=active_prompt)
                    else:
                        self._handle_generic_download(conn, buf, stripped, prompt=active_prompt)
                    continue

                if low.startswith("download system ftp"):
                    self._handle_download(conn, stripped)
                elif low.startswith("sh startup slot"):
                    self._handle_sh_startup(conn, stripped)
                elif low in ("write", "save", "copy running-config startup-config"):
                    self._handle_save(conn, buf, stripped, prompt=active_prompt)
                else:
                    self._send(conn, f"{stripped}\r\n% Invalid command\r\n{active_prompt}")
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _handle_download(self, conn: socket.socket, cmd: str) -> None:
        self._download_attempts += 1
        if self.scrolled_echo and "#" in cmd:
            self._send(conn, f"{self.hostname}#download system ftp\r{self.hostname}#$92.168.1.100 upgrade upg4Ftp# slot 8 10.4.83.system.bin\r\n")
        elif self.fault_mode == "split_hash_echo" and "#" in cmd:
            prefix, suffix = cmd.split("#", 1)
            self._send(conn, f"{self.hostname}#{prefix}#")
            time.sleep(0.15)
            self._send(conn, f"{suffix}\r\n")
        else:
            self._send(conn, f"{cmd}\r\n")

        self._send(conn, "Waiting...\r\nStart ...\r\nGetting source file from server ..\r\n")

        if self.fault_mode == "stall_download":
            while not self._stop.is_set():
                time.sleep(0.1)
            return

        if self.fault_mode == "download_fail" or (self.fail_first_download_only and self._download_attempts == 1):
            self._send(conn, "FTP error: Login failed or file not found\r\n")
            self._send(conn, f"{self.hostname}#")
            return

        for _ in range(self.dot_chunks):
            if self._stop.is_set():
                return
            self._send(conn, "........")
            time.sleep(self.dot_delay)

        if not self.skip_slot_update:
            slot_match = re.search(r"slot\s+(\d+)", cmd, re.IGNORECASE)
            if slot_match:
                self._slot_next[int(slot_match.group(1))] = "10.4.83_20260610"

        self._send(conn, "\r\nWriting file ..........\r\n")
        self._send(conn, "Set successfully\r\n\r\n")
        self._send(conn, 'WARNING:download system success, "boot [slot X] next-startup" may needed\r\n')
        self._send(conn, f"{self.hostname}#")

    def _handle_sh_startup(self, conn: socket.socket, cmd: str) -> None:
        match = re.search(r"slot\s+(\d+)", cmd, re.IGNORECASE)
        slot = int(match.group(1)) if match else 7
        next_ver = self._slot_next.get(slot, "10.4.82_20260422")
        self._send(conn, f"{cmd}\r\n")
        output = (
            f"SlotId           : {slot}\r\n"
            "                 version              filelength          comments\r\n"
            "  system1        : 10.4.82_20260422   183317535           current\r\n"
            f"  system2        : {next_ver}   183365625           nextstartup\r\n"
            "  bootrom        : 1.2.4\r\n"
            f"{self.hostname}#"
        )
        self._send(conn, output)

    def _handle_save(self, conn: socket.socket, buf: bytearray, cmd: str, prompt: Optional[str] = None) -> None:
        p = prompt or f"{self.hostname}#"
        if not self.no_echo_save:
            self._send(conn, f"{cmd}\r\n")
        if self.write_confirm:
            self._send(conn, "Save current configuration to flash? [y/n]: ")
            ans = self._recv_line(conn, buf)
            if ans is None or ans.lower() not in ("y", "yes"):
                self._send(conn, f"\r\nAborted.\r\n{p}")
                return
        self._send(conn, f"\r\nBuilding configuration...\r\n[OK]\r\n{p}")

    def _handle_generic_download(self, conn: socket.socket, buf: bytearray, cmd: str, prompt: str) -> None:
        self._send(conn, f"{cmd}\r\n")
        if self.confirm_on_download:
            self._send(conn, "Destination filename [image.bin]? ")
            dest = self._recv_line(conn, buf)
            if dest is None:
                return
            self._send(conn, "\r\nOverwrite existing image? [y/n]: ")
            ans = self._recv_line(conn, buf)
            if ans is None or ans.strip().lower() not in ("y", "yes"):
                self._send(conn, f"\r\nAborted.\r\n{prompt}")
                return
        self._send(conn, "\r\nLoading image from ftp...\r\n")
        for _ in range(self.dot_chunks):
            if self._stop.is_set():
                return
            self._send(conn, "!!!!")
            time.sleep(self.dot_delay)
        self._send(conn, "\r\n183365625 bytes copied in 12.4 secs (0 errors)\r\n")
        if self.ask_reboot_on_download:
            self._send(conn, "Do you want to reload now? [y/n]: ")
            rb = self._recv_line(conn, buf)
            self.reboot_prompt_answer = rb
            self._send(conn, f"\r\nReload skipped.\r\n{prompt}")
            return
        self._send(conn, f"{prompt}")

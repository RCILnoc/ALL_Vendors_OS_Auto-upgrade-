"""High-concurrency 9-vendor x 50-IP (450 virtual routers) stress, chaos & edge-case QA tests."""

from __future__ import annotations

import socket
import sys
import threading
import time
from pathlib import Path

import openpyxl

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from models import (
    DEFAULT_COMMANDS,
    DEFAULT_VENDOR_NAME,
    ExecutionMode,
    RouterStatus,
    UpgradeConfig,
)
from storage import ReportExporter
from upgrader import BatchUpgradeRunner, RouterUpgrader


class _MultiClientVendorServer:
    """High-concurrency virtual Telnet router farm bound on 0.0.0.0 to accept 50+ distinct 127.0.x.y IPs."""

    def __init__(self, handler_fn) -> None:
        self._handler = handler_fn
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.port: int = 0
        self.lock = threading.Lock()
        self.conn_count = 0
        self.errors: list[str] = []
        self.reboot_replies: list[str | None] = []

    def __enter__(self) -> _MultiClientVendorServer:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("0.0.0.0", 0))
        self._sock.listen(128)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread:
            self._thread.join(timeout=3.0)

    def _accept_loop(self) -> None:
        while not self._stop.is_set() and self._sock:
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                self.conn_count += 1
                cid = self.conn_count
            threading.Thread(target=self._handle_conn, args=(conn, cid), daemon=True).start()

    def _handle_conn(self, conn: socket.socket, cid: int) -> None:
        conn.settimeout(5.0)
        buf = bytearray()

        def recv_line() -> str | None:
            while b"\n" not in buf:
                if self._stop.is_set():
                    return None
                try:
                    data = conn.recv(4096)
                except OSError:
                    return None
                if not data:
                    return None
                i = 0
                while i < len(data):
                    if data[i] == 255 and i + 2 < len(data):
                        i += 3
                    else:
                        buf.append(data[i])
                        i += 1
            idx = buf.index(b"\n")
            line = bytes(buf[:idx]).decode("utf-8", errors="replace").strip("\r")
            del buf[: idx + 1]
            return line

        def recv_char() -> str | None:
            while not buf:
                try:
                    data = conn.recv(4096)
                except OSError:
                    return None
                if not data:
                    return None
                buf.extend(data)
            return bytes([buf.pop(0)]).decode("utf-8", errors="replace")

        def send(txt: str) -> None:
            conn.sendall(txt.encode("utf-8"))

        try:
            self._handler(self, cid, conn, send, recv_line, recv_char)
        except Exception as exc:
            with self.lock:
                self.errors.append(f"conn#{cid}: {exc}")
        finally:
            try:
                conn.close()
            except OSError:
                pass


def test_nine_vendors_fifty_ips_each_450_virtual_routers_stress(tmp_path: Path):
    def h_ler(srv, cid, _conn, send, rl, _rc):
        host = f"CYI-LER-{cid:03d}"
        send("\xff\xfb\x01\xff\xfb\x03Login:")
        u = rl()
        if u is None:
            return
        send(f"{u}\r\nPassword:")
        if rl() != "LerP@ss#1":
            send("\r\n% Authentication failed\r\nLogin:")
            return
        send(f"\r\n{host}>")
        en = rl()
        if en is None:
            return
        send(f"{en}\r\nPassword:")
        if rl() != "EnP@ss#2":
            send(f"\r\n% Bad secrets\r\n{host}>")
            return
        send(f"\r\n{host}#")
        slots = {7: "10.4.82_20260422", 8: "10.4.82_20260422"}
        while True:
            cmd = rl()
            if cmd is None or cmd.lower() == "exit":
                break
            if cmd.startswith("download system ftp"):
                send(f"{host}#download system ftp 192.168.1.100\r{host}#${cmd[25:]}\r\n")
                send("Waiting...\r\nStart ...\r\nGetting source file from server ..\r\n")
                send("................\r\nWriting file .....\r\nSet successfully\r\n\r\n")
                send(f'WARNING:download system success, "boot [slot X] next-startup" may needed\r\n{host}#')
                if "slot 8" in cmd:
                    slots[8] = "10.4.83_20260610"
                if "slot 7" in cmd:
                    slots[7] = "10.4.83_20260610"
            elif cmd.startswith("sh startup slot"):
                s = int(cmd.split()[-1])
                send(
                    f"{cmd}\r\nSlotId : {s}\r\n"
                    f"  system1 : 10.4.82_20260422 183317535 current\r\n"
                    f"  system2 : {slots[s]} 183365625 nextstartup\r\n"
                    f"  bootrom : 1.2.4\r\n{host}#"
                )
            elif cmd == "write":
                send("write\r\nSave current configuration to flash? [y/n]: ")
                rl()
                send(f"\r\nBuilding configuration...\r\n[OK]\r\n{host}#")

    def h_cisco(srv, cid, _conn, send, rl, rc):
        host = f"CISCO-C9300-{cid:02d}"
        send("User Access Verification\r\nUsername: ")
        rl()
        send("Password: ")
        rl()
        send(f"\r\n{host}>")
        rl()
        send("Password: ")
        rl()
        send(f"\r\n{host}#")
        while True:
            cmd = rl()
            if cmd is None or cmd.lower() == "exit":
                break
            if cmd.startswith("copy "):
                send(f"{cmd}\r\nDestination filename [c9300.bin]? ")
                rl()
                send("\r\nDo you want to over write? [confirm]")
                rl()
                send("\r\n!!!!!!!!\r\n512000000 bytes copied in 12.1 secs (0 errors)\r\nProceed with reload? [y/n]: ")
                ans = rl()
                with srv.lock:
                    srv.reboot_replies.append(ans)
                send(f"\r\nReload skipped.\r\n{host}#")
            elif cmd == "show version":
                send("show version\r\nCisco IOS XE 17.09.04a\r\n --More-- ")
                rc()
                send(f"\r\nModel C9300-48P\r\n{host}#")
            elif cmd == "write memory":
                send(f"write memory\r\nBuilding configuration...\r\n[OK]\r\n{host}#")

    def h_huawei(srv, cid, _conn, send, rl, rc):
        host = f"HUAWEI-NE40-{cid:02d}"
        send("Username:")
        rl()
        send("Password:")
        rl()
        send(f"\r\n<{host}>")
        while True:
            cmd = rl()
            if cmd is None or cmd.lower() in ("exit", "quit"):
                break
            if cmd.startswith("startup "):
                send(f"{cmd}\r\nInfo: Operating....done.\r\nInfo: Succeeded in setting software.\r\n<{host}>")
            elif cmd == "display version":
                send("display version\r\nVRP Version 8.220\r\n  ---- More ----")
                rc()
                send(f"\r\nUptime 100d\r\n<{host}>")
            elif cmd == "save":
                send("save\r\nAre you sure to continue?[Y/N]")
                rl()
                send("\r\nPlease input the file name(*.cfg, *.zip)[vrpcfg.zip]:")
                rl()
                send(f"\r\nInfo: Save configuration successfully.\r\n<{host}>")

    def h_juniper(srv, cid, _conn, send, rl, rc):
        host = f"MX480-{cid:02d}"
        send("login: ")
        rl()
        send("Password:")
        rl()
        send(f"\r\nadmin@{host}> ")
        while True:
            cmd = rl()
            if cmd is None or cmd.lower() == "exit":
                break
            if cmd.startswith("request system"):
                send(f"{cmd}\r\nVerified package.\r\nWARNING: A reboot is required.\r\nadmin@{host}> ")
            elif cmd == "show version":
                send(f"show version\r\nHostname: {host}\r\n---(more 50%)---")
                rc()
                send(f"\r\nJunos: 23.4R2\r\nadmin@{host}> ")

    def h_nokia(srv, cid, _conn, send, rl, rc):
        host = f"SR7-PE{cid:02d}"
        send("Login: ")
        rl()
        send("Password: ")
        rl()
        send(f"\r\nA:{host}# ")
        while True:
            cmd = rl()
            if cmd is None or cmd.lower() == "exit":
                break
            if cmd.startswith("file copy"):
                send(f"{cmd}\r\nCopying... 100%\r\n1 file copied.\r\n*A:{host}# ")
            elif cmd == "show version":
                send("show version\r\nTiMOS-B-23.10.R2\r\nPress any key to continue (Q to quit)")
                rc()
                send(f"\r\nNokia 7750 SR\r\n*A:{host}# ")
            elif cmd == "admin save":
                send(f"admin save\r\nCompleted.\r\nA:{host}# ")

    def h_unknown_tejas(srv, cid, _conn, send, rl, _rc):
        host = f"TEJAS-TJ1400-{cid:02d}"
        send("Tejas Networks\r\nlogin:")
        rl()
        send("Password:")
        rl()
        send(f"\r\n{host}>")
        rl()
        send("Password:")
        rl()
        send(f"\r\n{host}#")
        while True:
            cmd = rl()
            if cmd is None or cmd.lower() == "exit":
                break
            if cmd.startswith("download sw"):
                send(f"{cmd}\r\nDownloading: 50% ... 100%\r\nApply to secondary bank? [y/n]: ")
                rl()
                send(f"\r\nFirmware staged.\r\n{host}#")
            elif cmd == "show software":
                send(f"show software\r\nPrimary: 10.0.5  Secondary: 10.0.9\r\n{host}#")
            elif cmd == "save config":
                send(f"save config\r\nConfig saved OK.\r\n{host}#")

    def h_unknown_zte(srv, cid, _conn, send, rl, _rc):
        host = f"ZTE-ZXR10-{cid:02d}"
        send("User Name:")
        rl()
        send("Passwd:")
        rl()
        send(f"\r\n{host}>")
        rl()
        send("Passwd:")
        rl()
        send(f"\r\n{host}#")
        while True:
            cmd = rl()
            if cmd is None or cmd.lower() == "exit":
                break
            if cmd.startswith("copy ftp"):
                send(f"{cmd}\r\nAre you sure to overwrite?(y/n):")
                rl()
                send(f"\r\n####\r\nTransfer complete.\r\n{host}#")
            elif cmd == "show boot":
                send(f"show boot\r\nNext Boot Image: zxr10-v5.2.bin\r\n{host}#")
            elif cmd == "write":
                send(f"write\r\n[OK]\r\n{host}#")

    def h_unknown_aruba(srv, cid, _conn, send, rl, rc):
        host = f"ARUBA-CX-{cid:02d}"
        send("Aruba OS-CX Banner\r\nPress any key to continue")
        rc()
        send("\r\nAccount: ")
        rl()
        send("Passcode: ")
        rl()
        send(f"\r\n{host}# ")
        while True:
            cmd = rl()
            if cmd is None or cmd.lower() == "exit":
                break
            if cmd.startswith("copy tftp"):
                send(f"{cmd}\r\nVerifying image...\r\nSuccess.\r\nDo you want to reboot now? [yes/no]: ")
                ans = rl()
                with srv.lock:
                    srv.reboot_replies.append(ans)
                send(f"\r\nReboot deferred.\r\n{host}# ")
            elif cmd == "show images":
                send(f"show images\r\nSecondary Image: FL.10.13.1000\r\n{host}# ")
            elif cmd == "write mem":
                send(f"write mem\r\nSuccess.\r\n{host}# ")

    def h_unknown_linux(srv, cid, _conn, send, rl, _rc):
        host = f"edge-gw-{cid:02d}"
        send("OpenWrt Carrier Linux\r\nlogin: ")
        rl()
        send("Password: ")
        rl()
        send(f"\r\nroot@{host}:~# ")
        while True:
            cmd = rl()
            if cmd is None or cmd.lower() == "exit":
                break
            if cmd.startswith("sysupgrade-stage"):
                send(f"{cmd}\r\nFetching image...\r\nSTAGE_DONE\r\nroot@{host}:~# ")
            elif cmd == "uname -r":
                send(f"uname -r\r\n6.6.54-carrier\r\nroot@{host}:~# ")

    vendor_specs = [
        (h_ler, dict(
            vendor_name=DEFAULT_VENDOR_NAME, login_id="tele.eng", login_password="LerP@ss#1", enable_password="EnP@ss#2",
            use_enable=True, enable_command="EN", commands=list(DEFAULT_COMMANDS),
            verify_startup=True, verify_command="", skip_if_already_upgraded=True,
            run_save_command=True, save_command="write", require_strict_success=True,
        )),
        (h_cisco, dict(
            vendor_name="Cisco IOS / IOS-XE", login_id="noc", login_password="Cisco#1", enable_password="",
            use_enable=True, enable_command="enable", commands=["copy ftp://192.168.1.100/c9300.bin flash:"],
            verify_startup=True, verify_command="show version", skip_if_already_upgraded=False,
            run_save_command=True, save_command="write memory", require_strict_success=False,
        )),
        (h_huawei, dict(
            vendor_name="Huawei VRP", login_id="noc", login_password="", enable_password="",
            use_enable=False, enable_command="super", commands=["startup system-software vrp8.cc"],
            verify_startup=True, verify_command="display version", skip_if_already_upgraded=False,
            run_save_command=True, save_command="save", require_strict_success=False,
        )),
        (h_juniper, dict(
            vendor_name="Juniper Junos", login_id="admin", login_password="Junos#1", enable_password="",
            use_enable=False, enable_command="", commands=["request system software add ftp://192.168.1.100/junos.tgz"],
            verify_startup=True, verify_command="show version", skip_if_already_upgraded=False,
            run_save_command=False, save_command="", require_strict_success=False,
        )),
        (h_nokia, dict(
            vendor_name="Nokia SR OS", login_id="admin", login_password="Nokia#1", enable_password="",
            use_enable=False, enable_command="", commands=["file copy ftp://192.168.1.100/both.tim cf3:\\"],
            verify_startup=True, verify_command="show version", skip_if_already_upgraded=False,
            run_save_command=True, save_command="admin save", require_strict_success=False,
        )),
        (h_unknown_tejas, dict(
            vendor_name="Tejas TJ1400", login_id="tejas", login_password="Tejas#1", enable_password="TejasEn#2",
            use_enable=True, enable_command="enable", commands=["download sw ftp 192.168.1.100 tj1400.img"],
            verify_startup=True, verify_command="show software", skip_if_already_upgraded=False,
            run_save_command=True, save_command="save config", require_strict_success=False,
        )),
        (h_unknown_zte, dict(
            vendor_name="ZTE ZXR10", login_id="zte", login_password="Zte#1", enable_password="",
            use_enable=True, enable_command="enable", commands=["copy ftp 192.168.1.100 zxr10.bin"],
            verify_startup=True, verify_command="show boot", skip_if_already_upgraded=False,
            run_save_command=True, save_command="write", require_strict_success=False,
        )),
        (h_unknown_aruba, dict(
            vendor_name="Aruba OS-CX", login_id="admin", login_password="Aruba#1", enable_password="",
            use_enable=False, enable_command="", commands=["copy tftp://192.168.1.100/aruba.swi secondary"],
            verify_startup=True, verify_command="show images", skip_if_already_upgraded=False,
            run_save_command=True, save_command="write mem", require_strict_success=False,
        )),
        (h_unknown_linux, dict(
            vendor_name="OpenWrt Carrier Linux", login_id="root", login_password="", enable_password="",
            use_enable=False, enable_command="", commands=["sysupgrade-stage http://192.168.1.100/fw.bin"],
            verify_startup=True, verify_command="uname -r", skip_if_already_upgraded=False,
            run_save_command=False, save_command="", require_strict_success=False, success_pattern="STAGE_DONE",
        )),
    ]

    ips_50 = [f"127.0.1.{i}" for i in range(1, 51)]
    total_passed = 0

    for handler, cfg_kw in vendor_specs:
        with _MultiClientVendorServer(handler) as srv:
            cfg = UpgradeConfig(
                routers=ips_50,
                port=srv.port,
                connect_timeout=8.0,
                command_timeout=8.0,
                download_idle_timeout=10.0,
                download_max_timeout=30.0,
                max_workers=50,
                stagger_delay=0.0,
                download_retries=0,
                mode=ExecutionMode.LIVE,
                output_dir=str(tmp_path),
                **cfg_kw,
            )
            safe_label = cfg.vendor_name.replace(" ", "_").replace("/", "_")
            run_dir = ReportExporter.create_run_dir(tmp_path, safe_label)
            results, report_path = BatchUpgradeRunner(cfg, lambda *_: None, threading.Event()).run_upgrades(
                run_dir=run_dir, auto_save_logs=True, export_excel=True
            )

        assert len(results) == 50
        ok_cnt = sum(1 for r in results if r.status == RouterStatus.SUCCESS)
        assert ok_cnt == 50, f"{cfg.vendor_name}: only {ok_cnt}/50 passed"
        total_passed += ok_cnt

        for r in results[:5]:
            log_text = Path(r.log_file).read_text(encoding="utf-8")
            for sec in cfg.secrets():
                assert sec not in log_text

        assert report_path is not None and report_path.exists()
        wb = openpyxl.load_workbook(report_path)
        ws = wb.active
        assert ws.max_row == 51
        if srv.reboot_replies:
            assert set(srv.reboot_replies) <= {"n", "no"}

    assert total_passed == 450


def test_chaos_50_routers_mixed_faults_and_retries(tmp_path: Path):
    attempts: dict[int, int] = {}
    lock = threading.Lock()

    def chaos_handler(srv, _cid, conn, send, rl, _rc):
        octet = int(conn.getsockname()[0].split(".")[-1])
        if 46 <= octet <= 50:
            return
        send("Login:")
        u = rl()
        send(f"{u}\r\nPassword:")
        rl()
        if 21 <= octet <= 30:
            send("\r\n% Authentication failed\r\nLogin:")
            return
        send(f"\r\nCHAOS-{octet:02d}#")
        while True:
            cmd = rl()
            if cmd is None or cmd.lower() == "exit":
                break
            if cmd.startswith("copy "):
                with lock:
                    attempts[octet] = attempts.get(octet, 0) + 1
                    att = attempts[octet]
                if 31 <= octet <= 40:
                    send(f"{cmd}\r\nLoading...\r\n")
                    return
                if 41 <= octet <= 45:
                    send(f"{cmd}\r\nLoading...\r\n")
                    srv._stop.wait(5.0)
                    return
                if 16 <= octet <= 20 and att == 1:
                    send(f"{cmd}\r\nFTP error: temporary glitch\r\nCHAOS-{octet:02d}#")
                    continue
                send(f"{cmd}\r\n100000 bytes copied\r\nCHAOS-{octet:02d}#")
            elif cmd == "write":
                send(f"write\r\n[OK]\r\nCHAOS-{octet:02d}#")

    with _MultiClientVendorServer(chaos_handler) as srv:
        cfg = UpgradeConfig(
            routers=[f"127.0.2.{i}" for i in range(1, 51)],
            port=srv.port,
            login_id="noc",
            login_password="Sec!@#$%^&*()_+",
            enable_password="",
            use_enable=False,
            commands=["copy ftp://1.1.1.1/os.bin flash:"],
            verify_startup=False,
            run_save_command=True,
            save_command="write",
            connect_timeout=2.0,
            command_timeout=2.0,
            download_idle_timeout=1.0,
            download_max_timeout=5.0,
            max_workers=50,
            stagger_delay=0.0,
            download_retries=1,
            mode=ExecutionMode.LIVE,
            vendor_name="ChaosVendor",
            require_strict_success=False,
        )
        run_dir = ReportExporter.create_run_dir(tmp_path, "CHAOS_50")
        results, _ = BatchUpgradeRunner(cfg, lambda *_: None, threading.Event()).run_upgrades(run_dir=run_dir)

    ok_r = [r for r in results if r.status == RouterStatus.SUCCESS]
    fail_r = [r for r in results if r.status == RouterStatus.FAILED]
    assert len(ok_r) == 20
    assert len(fail_r) == 30
    for r in results:
        text = Path(r.log_file).read_text(encoding="utf-8")
        assert "Sec!@#$%^&*()_+" not in text


def test_mid_batch_stop_50_concurrent_workers():
    def slow_handler(srv, _cid, _conn, send, _rl, _rc):
        send("Login:")
        srv._stop.wait(4.0)

    stop_ev = threading.Event()
    t0 = time.monotonic()
    with _MultiClientVendorServer(slow_handler) as srv:
        cfg = UpgradeConfig(
            routers=[f"127.0.3.{i}" for i in range(1, 51)],
            port=srv.port,
            login_id="noc",
            use_enable=False,
            commands=["copy ftp://1.1.1.1/a.bin flash:"],
            connect_timeout=3.0,
            command_timeout=5.0,
            max_workers=50,
            stagger_delay=0.05,
            mode=ExecutionMode.LIVE,
            require_strict_success=False,
        )
        threading.Timer(0.3, stop_ev.set).start()
        results, _ = BatchUpgradeRunner(cfg, lambda *_: None, stop_ev).run_upgrades(
            run_dir=None, auto_save_logs=False, export_excel=False
        )
    elapsed = time.monotonic() - t0
    assert elapsed < 2.5
    assert sum(1 for r in results if r.status == RouterStatus.STOPPED) == 50


def test_no_echo_router_error_and_interactive_prompt(tmp_path: Path):
    def no_echo_error(_srv, _cid, _conn, send, rl, _rc):
        send("Login:")
        rl()
        send("Password:")
        rl()
        send("\r\nNOECHO#")
        rl()
        send("Error: file not found\r\nNOECHO#")
        rl()

    with _MultiClientVendorServer(no_echo_error) as srv:
        cfg = UpgradeConfig(
            routers=["127.0.0.1"],
            port=srv.port,
            login_id="a",
            login_password="",
            use_enable=False,
            commands=["copy ftp://1.1.1.1/missing.bin flash:"],
            verify_startup=False,
            run_save_command=False,
            connect_timeout=3.0,
            command_timeout=3.0,
            download_idle_timeout=2.0,
            download_max_timeout=5.0,
            mode=ExecutionMode.LIVE,
            require_strict_success=False,
            download_retries=0,
        )
        res = RouterUpgrader(cfg, lambda *_: None, threading.Event()).upgrade_router("127.0.0.1")
    assert res.status == RouterStatus.FAILED
    assert "file not found" in res.error_message.lower()

    def no_echo_interactive(_srv, _cid, _conn, send, rl, _rc):
        send("Login:")
        rl()
        send("Password:")
        rl()
        send("\r\nNOECHO#")
        rl()
        send("Overwrite flash? [y/n]: ")
        if rl() == "y":
            send("\r\nDone!\r\nNOECHO#")
        rl()

    with _MultiClientVendorServer(no_echo_interactive) as srv2:
        cfg2 = UpgradeConfig(
            routers=["127.0.0.1"],
            port=srv2.port,
            login_id="a",
            login_password="",
            use_enable=False,
            commands=["flash_os img.bin"],
            verify_startup=False,
            run_save_command=False,
            connect_timeout=3.0,
            command_timeout=3.0,
            download_idle_timeout=3.0,
            download_max_timeout=8.0,
            mode=ExecutionMode.LIVE,
            require_strict_success=False,
            download_retries=0,
        )
        res2 = RouterUpgrader(cfg2, lambda *_: None, threading.Event()).upgrade_router("127.0.0.1")
    assert res2.status == RouterStatus.SUCCESS


def test_linux_prompt_directory_change_during_upgrade(tmp_path: Path):
    def linux_cd(_srv, _cid, _conn, send, rl, _rc):
        send("login: ")
        rl()
        send("Password: ")
        rl()
        send("\r\nroot@edge-01:~# ")
        while True:
            cmd = rl()
            if cmd is None or cmd.lower() == "exit":
                break
            if cmd.startswith("cd /tmp"):
                send(f"{cmd}\r\nroot@edge-01:/tmp# ")
            elif cmd.startswith("flash-stage"):
                send(f"{cmd}\r\nVerified OK\r\nroot@edge-01:/tmp# ")

    with _MultiClientVendorServer(linux_cd) as srv:
        cfg = UpgradeConfig(
            routers=["127.0.0.1"],
            port=srv.port,
            login_id="root",
            login_password="",
            use_enable=False,
            commands=["cd /tmp", "flash-stage image.bin"],
            verify_startup=False,
            run_save_command=False,
            connect_timeout=3.0,
            command_timeout=3.0,
            download_idle_timeout=3.0,
            download_max_timeout=8.0,
            mode=ExecutionMode.LIVE,
            vendor_name="OpenWrt Linux",
            require_strict_success=False,
            download_retries=0,
        )
        res = RouterUpgrader(cfg, lambda *_: None, threading.Event()).upgrade_router("127.0.0.1")
    assert res.status == RouterStatus.SUCCESS
    assert res.downloads_completed == 2

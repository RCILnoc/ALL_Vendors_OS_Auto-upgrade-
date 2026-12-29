"""Integration tests against MockTelnetRouter plus storage/report verification."""

from __future__ import annotations

import json
import sys
import threading
from pathlib import Path

import openpyxl

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from mock_router import MockTelnetRouter
from models import (
    DEFAULT_COMMANDS,
    DEFAULT_VENDOR_NAME,
    ExecutionMode,
    RouterResult,
    RouterStatus,
    UpgradeConfig,
    VendorProfile,
)
from storage import ReportExporter, SettingsStore
from upgrader import BatchUpgradeRunner, RouterUpgrader


def _make_config(port: int, tmp_path: Path, **overrides) -> UpgradeConfig:
    params = dict(
        routers=["127.0.0.1"],
        login_id="tele.mayuri.k",
        login_password="LoginPass!1",
        enable_password="EnablePass!2",
        commands=list(DEFAULT_COMMANDS),
        port=port,
        enable_command="EN",
        verify_startup=True,
        run_save_command=True,
        save_command="write",
        connect_timeout=5.0,
        command_timeout=5.0,
        download_idle_timeout=5.0,
        download_max_timeout=30.0,
        max_workers=2,
        mode=ExecutionMode.LIVE,
        output_dir=str(tmp_path),
    )
    params.update(overrides)
    return UpgradeConfig(**params)


def test_full_live_upgrade_verify_save_and_split_hash_echo(tmp_path: Path):
    logs = []
    with MockTelnetRouter(fault_mode="split_hash_echo", dot_chunks=4, dot_delay=0.05) as router:
        cfg = _make_config(router.port, tmp_path)
        upgrader = RouterUpgrader(cfg, lambda ip, lvl, msg: logs.append((ip, lvl, msg)), threading.Event())
        res = upgrader.upgrade_router("127.0.0.1")

    assert res.status == RouterStatus.SUCCESS
    assert res.hostname == "CYI-LER-112"
    assert res.downloads_completed == 2
    assert res.downloads_total == 2
    assert res.config_saved == "Yes"
    assert res.slot_results[7].current_version == "10.4.82_20260422"
    assert res.slot_results[7].nextstartup_version == "10.4.83_20260610"
    assert res.slot_results[8].nextstartup_version == "10.4.83_20260610"
    # Ensure no reboot command was ever sent
    assert all(not c.lower().startswith(("reboot", "reload", "boot")) for c in router.received_commands)
    # Ensure secrets are never leaked in logs or transcript
    combined = "\n".join(res.transcript) + "\n".join(m for _, _, m in logs)
    assert "LoginPass!1" not in combined
    assert "EnablePass!2" not in combined


def test_progress_dots_reset_idle_timeout_while_stalled_times_out(tmp_path: Path):
    # Progress dots arrive every 0.25s for 1.5s total -> exceeds idle_timeout=0.7s if NOT reset!
    with MockTelnetRouter(dot_chunks=6, dot_delay=0.25) as router:
        cfg = _make_config(router.port, tmp_path, download_idle_timeout=0.7, download_max_timeout=10.0)
        res = RouterUpgrader(cfg, lambda *_: None, threading.Event()).upgrade_router("127.0.0.1")
    assert res.status == RouterStatus.SUCCESS

    # Stalled download emits nothing -> must trigger idle timeout
    with MockTelnetRouter(fault_mode="stall_download") as router:
        cfg = _make_config(router.port, tmp_path, download_idle_timeout=0.6, download_max_timeout=5.0)
        res = RouterUpgrader(cfg, lambda *_: None, threading.Event()).upgrade_router("127.0.0.1")
    assert res.status == RouterStatus.FAILED
    assert "timeout" in res.error_message.lower()


def test_bad_login_and_bad_enable_fail_fast(tmp_path: Path):
    with MockTelnetRouter(fault_mode="bad_login") as router:
        cfg = _make_config(router.port, tmp_path)
        res = RouterUpgrader(cfg, lambda *_: None, threading.Event()).upgrade_router("127.0.0.1")
    assert res.status == RouterStatus.FAILED
    assert "auth" in res.error_message.lower() or "login" in res.error_message.lower()

    with MockTelnetRouter(fault_mode="bad_enable") as router:
        cfg = _make_config(router.port, tmp_path)
        res = RouterUpgrader(cfg, lambda *_: None, threading.Event()).upgrade_router("127.0.0.1")
    assert res.status == RouterStatus.FAILED
    assert "enable" in res.error_message.lower() or "secret" in res.error_message.lower()


def test_download_failure_aborts_before_second_command_verify_or_save(tmp_path: Path):
    with MockTelnetRouter(fault_mode="download_fail") as router:
        cfg = _make_config(router.port, tmp_path, download_retries=0)
        res = RouterUpgrader(cfg, lambda *_: None, threading.Event()).upgrade_router("127.0.0.1")

    assert res.status == RouterStatus.FAILED
    assert res.downloads_completed == 0
    assert res.config_saved == "No"
    assert not any("slot 7" in c.lower() and "download" in c.lower() for c in router.received_commands)
    assert not any(c.lower() == "write" for c in router.received_commands)


def test_skip_already_upgraded_slots(tmp_path: Path):
    with MockTelnetRouter(already_upgraded=True) as router:
        cfg = _make_config(router.port, tmp_path, skip_if_already_upgraded=True)
        res = RouterUpgrader(cfg, lambda *_: None, threading.Event()).upgrade_router("127.0.0.1")

    assert res.status == RouterStatus.SUCCESS
    assert res.downloads_completed == 2
    assert res.downloads_skipped == 2
    assert res.config_saved == "Skipped (up to date)"
    assert not any(c.lower().startswith("download system ftp") for c in router.received_commands)
    assert not any(c.lower() == "write" for c in router.received_commands)


def test_transient_retry_and_scrolled_echo(tmp_path: Path):
    with MockTelnetRouter(fail_first_download_only=True, scrolled_echo=True, dot_chunks=2, dot_delay=0.02) as router:
        cfg = _make_config(router.port, tmp_path, download_retries=1)
        res = RouterUpgrader(cfg, lambda *_: None, threading.Event()).upgrade_router("127.0.0.1")

    assert res.status == RouterStatus.SUCCESS
    assert res.downloads_completed == 2
    assert res.config_saved == "Yes"
    assert router._download_attempts == 3


def test_dry_run_and_stop_event(tmp_path: Path):
    cfg = _make_config(23, tmp_path, mode=ExecutionMode.DRY_RUN)
    res = RouterUpgrader(cfg, lambda *_: None, threading.Event()).upgrade_router("127.0.0.1")
    assert res.status == RouterStatus.DRY_RUN_OK
    assert res.downloads_completed == 2
    assert res.config_saved == "Simulated"

    stop_event = threading.Event()
    stop_event.set()
    res_stopped = RouterUpgrader(cfg, lambda *_: None, stop_event).upgrade_router("127.0.0.1")
    assert res_stopped.status == RouterStatus.STOPPED


def test_batch_runner_settings_store_and_excel_export(tmp_path: Path):
    # Settings store must NEVER persist passwords
    settings_path = tmp_path / "settings.json"
    store = SettingsStore(settings_path)
    store.save(
        {
            "login_id": "tele.mayuri.k",
            "login_password": "LoginPass!1",
            "enable_password": "EnablePass!2",
            "password": "secret",
            "save_command": "write",
            "commands_text": "\n".join(DEFAULT_COMMANDS),
        }
    )
    raw_json = json.loads(settings_path.read_text(encoding="utf-8"))
    assert raw_json["login_id"] == "tele.mayuri.k"
    assert "login_password" not in raw_json
    assert "enable_password" not in raw_json
    assert "password" not in raw_json

    with MockTelnetRouter(dot_chunks=2, dot_delay=0.02, host="127.0.0.1") as router1:
        with MockTelnetRouter(dot_chunks=2, dot_delay=0.02, host="127.0.0.2", bind_port=router1.port, hostname="CYI-LER-113") as router2:
            cfg = _make_config(
                router1.port,
                tmp_path,
                routers=["127.0.0.1", "127.0.0.2"],
                max_workers=2,
                stagger_delay=0.05,
            )
            run_dir = ReportExporter.create_run_dir(tmp_path, "LIVE")
            runner = BatchUpgradeRunner(cfg, lambda *_: None, threading.Event())
            results, report_path = runner.run_upgrades(run_dir=run_dir, auto_save_logs=True, export_excel=True)

    assert len(results) == 2
    assert {r.hostname for r in results} == {"CYI-LER-112", "CYI-LER-113"}
    assert all(r.status == RouterStatus.SUCCESS for r in results)
    assert all(r.duration_seconds > 0 for r in results)
    assert report_path is not None and report_path.exists()

    log_file = Path(results[0].log_file)
    assert log_file.exists()
    log_text = log_file.read_text(encoding="utf-8")
    assert "LoginPass!1" not in log_text
    assert "EnablePass!2" not in log_text

    wb = openpyxl.load_workbook(report_path)
    ws = wb.active
    headers = [cell.value for cell in ws[1]]
    assert "Duration (s)" in headers
    assert "Skipped" in headers
    assert "Slot 7 Next-Startup" in headers
    assert "Slot 8 Next-Startup" in headers
    assert ws.cell(row=2, column=3).value == "SUCCESS"
    assert ws.cell(row=3, column=3).value == "SUCCESS"


def test_exact_screenshot_replay_with_cr_prompt_split(tmp_path: Path):
    import socket
    import time

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def handle():
        conn, _ = srv.accept()
        conn.settimeout(2.0)
        buf = bytearray()

        def recv_line():
            while b"\n" not in buf:
                data = conn.recv(4096)
                if not data:
                    return None
                buf.extend(data)
            idx = buf.index(b"\n")
            line = bytes(buf[:idx]).decode().strip("\r")
            del buf[: idx + 1]
            return line

        try:
            conn.sendall(b"Login:")
            user = recv_line()
            conn.sendall(f"{user}\r\nPassword:".encode())
            _pwd = recv_line()
            conn.sendall(b"\r\nCYI-LER-112>")
            en = recv_line()
            conn.sendall(f"{en}\r\nPassword:".encode())
            _ep = recv_line()
            conn.sendall(b"\r\nCYI-LER-112#")

            slots = {7: "10.4.82_20260422", 8: "10.4.82_20260422"}
            while True:
                cmd = recv_line()
                if cmd is None:
                    break
                if cmd.startswith("download system ftp"):
                    conn.sendall(b"CYI-LER-112#download system ftp 192.168.1.100")
                    time.sleep(0.05)
                    conn.sendall(b"\rCYI-LER-112#")
                    time.sleep(0.05)
                    conn.sendall(b"$92.168.1.100 upgrade upg4Ftp# slot 8 10.4.83.system.bin\r\n")
                    conn.sendall(b"Waiting...\r\nStart ...\r\nGetting source file from server ..\r\n")
                    conn.sendall(b"." * 89 + b"\r\n")
                    conn.sendall(b"Writing file ")
                    time.sleep(0.05)
                    conn.sendall(b"..........\r\nSet successfully\r\n\r\n")
                    conn.sendall(
                        b'WARNING:download system success, "boot [slot X] next-startup" may needed\r\nCYI-LER-112#'
                    )
                    if "slot 8" in cmd:
                        slots[8] = "10.4.83_20260610"
                    if "slot 7" in cmd:
                        slots[7] = "10.4.83_20260610"
                elif cmd.startswith("sh startup slot"):
                    s = int(cmd.split()[-1])
                    out = (
                        f"{cmd}\r\n"
                        f"SlotId          : {s}\r\n"
                        "                  version              filelength        comments\r\n"
                        "system1         : 10.4.82_20260422     183317535         current\r\n"
                        f"system2         : {slots[s]}     183365625         nextstartup\r\n"
                        "bootrom         : 1.2.4\r\n"
                        "CYI-LER-112#"
                    )
                    conn.sendall(out.encode())
                elif cmd == "write":
                    conn.sendall(b"write\r\nBuilding configuration...\r\n[OK]\r\nCYI-LER-112#")
        finally:
            conn.close()
            srv.close()

    t = threading.Thread(target=handle, daemon=True)
    t.start()

    steps = []
    cfg = _make_config(port, tmp_path, download_retries=0)
    res = RouterUpgrader(
        cfg,
        lambda ip, lvl, msg: None,
        threading.Event(),
        update_cb=lambda r: steps.append(r.current_step),
    ).upgrade_router("127.0.0.1")
    t.join(timeout=2.0)

    assert res.status == RouterStatus.SUCCESS
    assert res.hostname == "CYI-LER-112"
    assert res.downloads_completed == 2
    assert res.config_saved == "Yes"
    assert res.slot_results[7].current_version == "10.4.82_20260422"
    assert res.slot_results[7].nextstartup_version == "10.4.83_20260610"
    assert res.slot_results[7].bootrom_version == "1.2.4"
    assert res.slot_results[8].current_version == "10.4.82_20260422"
    assert res.slot_results[8].nextstartup_version == "10.4.83_20260610"
    assert res.slot_results[8].bootrom_version == "1.2.4"
    assert any("Writing flash" in s for s in steps)


def test_verification_fails_when_nextstartup_not_updated(tmp_path: Path):
    with MockTelnetRouter(skip_slot_update=True, dot_chunks=2, dot_delay=0.02) as router:
        cfg = _make_config(router.port, tmp_path, download_retries=0)
        res = RouterUpgrader(cfg, lambda *_: None, threading.Event()).upgrade_router("127.0.0.1")

    assert res.status == RouterStatus.FAILED
    assert "verification failed" in res.error_message.lower()
    assert "boot slot" in res.error_message.lower()
    assert res.config_saved == "No"
    assert not any(c.lower() == "write" for c in router.received_commands)


def test_save_prompt_without_echo_newline(tmp_path: Path):
    with MockTelnetRouter(no_echo_save=True, dot_chunks=2, dot_delay=0.02) as router:
        cfg = _make_config(router.port, tmp_path, download_retries=0)
        res = RouterUpgrader(cfg, lambda *_: None, threading.Event()).upgrade_router("127.0.0.1")

    assert res.status == RouterStatus.SUCCESS
    assert res.config_saved == "Yes"


def test_simulated_mode_runs_real_telnet_engine_and_captures_raw_cli(tmp_path: Path):
    cfg = _make_config(23, tmp_path, mode=ExecutionMode.SIMULATED, routers=["10.20.30.40"])
    run_dir = ReportExporter.create_run_dir(tmp_path, "SIMULATED")
    runner = BatchUpgradeRunner(cfg, lambda *_: None, threading.Event())
    results, report_path = runner.run_upgrades(run_dir=run_dir, auto_save_logs=True, export_excel=True)

    assert len(results) == 1
    res = results[0]
    assert res.status == RouterStatus.SUCCESS
    assert res.hostname == "SIM-LER-40"
    assert res.downloads_completed == 2
    assert res.config_saved == "Yes"
    assert res.slot_results[7].nextstartup_version == "10.4.83_20260610"
    assert res.slot_results[8].nextstartup_version == "10.4.83_20260610"

    raw_cli = "".join(res.raw_cli_output)
    assert "Set successfully" in raw_cli
    assert "SlotId" in raw_cli
    assert "LoginPass!1" not in raw_cli
    assert "EnablePass!2" not in raw_cli

    log_text = Path(res.log_file).read_text(encoding="utf-8")
    assert "RAW ROUTER CLI TRANSCRIPT" in log_text
    assert "Set successfully" in log_text
    assert "LoginPass!1" not in log_text
    assert "EnablePass!2" not in log_text
    assert report_path is not None and report_path.exists()


def test_dangerous_save_and_enable_commands_blocked(tmp_path: Path):
    cfg_save = _make_config(23, tmp_path, mode=ExecutionMode.DRY_RUN, save_command="write; reboot")
    res_save = RouterUpgrader(cfg_save, lambda *_: None, threading.Event()).upgrade_router("127.0.0.1")
    assert res_save.status == RouterStatus.FAILED
    assert "blocked" in res_save.error_message.lower()

    cfg_en = _make_config(23, tmp_path, mode=ExecutionMode.DRY_RUN, enable_command="EN && reload")
    res_en = RouterUpgrader(cfg_en, lambda *_: None, threading.Event()).upgrade_router("127.0.0.1")
    assert res_en.status == RouterStatus.FAILED
    assert "blocked" in res_en.error_message.lower()


def test_portable_settings_default_and_fallback(tmp_path: Path):
    settings_path = tmp_path / "settings.json"
    store = SettingsStore(settings_path)
    default_reports = tmp_path / "reports"
    store.save({"output_dir": str(default_reports), "login_id": "noc"})
    saved_json = json.loads(settings_path.read_text(encoding="utf-8"))
    assert saved_json["output_dir"] == ""
    loaded = store.load()
    assert Path(loaded["output_dir"]).resolve() == default_reports.resolve()

    # Inaccessible drive letter falls back cleanly to <settings_dir>/reports
    settings_path.write_text(json.dumps({"output_dir": "Z:\\__no_such_drive__\\reports"}), encoding="utf-8")
    fallback = store.load()
    assert Path(fallback["output_dir"]).resolve() == default_reports.resolve()


def test_csv_export_formula_sanitization_and_run_dir_collision(tmp_path: Path):
    res = RouterResult(
        ip="10.0.0.1",
        hostname="=HYPERLINK(\"http://bad\")",
        status=RouterStatus.FAILED,
        error_message="+cmd|' /C calc'!A0",
        downloads_completed=0,
        downloads_total=2,
    )
    csv_path = ReportExporter.export_report([res], tmp_path / "report.csv")
    raw_bytes = csv_path.read_bytes()
    assert raw_bytes.startswith(b"IP Address,"), f"Expected real CSV header, got {raw_bytes[:20]!r}"
    csv_text = raw_bytes.decode("utf-8")
    assert "'=HYPERLINK" in csv_text
    assert "'+cmd|" in csv_text

    xlsx_path = ReportExporter.export_report([res], tmp_path / "report.xlsx")
    wb = openpyxl.load_workbook(xlsx_path)
    ws = wb.active
    assert ws.cell(row=2, column=2).value.startswith("'=")
    assert ws.cell(row=2, column=14).value.startswith("'+")

    dir1 = ReportExporter.create_run_dir(tmp_path, "SIMULATED")
    dir2 = ReportExporter.create_run_dir(tmp_path, "SIMULATED")
    assert dir1.exists() and dir2.exists() and dir1 != dir2


def test_live_upgrade_sends_exit_to_release_vty(tmp_path: Path):
    with MockTelnetRouter(dot_chunks=2, dot_delay=0.02) as router:
        cfg = _make_config(router.port, tmp_path)
        res = RouterUpgrader(cfg, lambda *_: None, threading.Event()).upgrade_router("127.0.0.1")
    assert res.status == RouterStatus.SUCCESS
    assert router.received_commands[-1].lower() == "exit"


def test_blank_login_and_enable_passwords_press_enter(tmp_path: Path):
    with MockTelnetRouter(login_password="", enable_password="", dot_chunks=2, dot_delay=0.02) as router:
        cfg = _make_config(router.port, tmp_path, login_password="", enable_password="")
        res = RouterUpgrader(cfg, lambda *_: None, threading.Event()).upgrade_router("127.0.0.1")
    assert res.status == RouterStatus.SUCCESS
    assert res.downloads_completed == 2
    assert any("pressing enter" in line.lower() for line in res.transcript)


def test_use_enable_disabled_skips_enable_command(tmp_path: Path):
    with MockTelnetRouter(
        no_enable_required=True,
        generic_commands=True,
        dot_chunks=2,
        dot_delay=0.02,
    ) as router:
        cfg = _make_config(
            router.port,
            tmp_path,
            use_enable=False,
            vendor_name="Generic CLI",
            require_strict_success=False,
            commands=["copy ftp://192.168.1.100/os.bin flash:"],
            verify_command="show version",
            save_command="write",
        )
        res = RouterUpgrader(cfg, lambda *_: None, threading.Event()).upgrade_router("127.0.0.1")
    assert res.status == RouterStatus.SUCCESS
    assert not any(c.upper() in ("EN", "ENABLE") for c in router.received_commands)
    assert "16.12.4" in res.verify_output


def test_custom_vendor_cisco_interactive_prompts_and_reboot_declined(tmp_path: Path):
    with MockTelnetRouter(
        hostname="CORE-SW-01",
        generic_commands=True,
        confirm_on_download=True,
        ask_reboot_on_download=True,
        dot_chunks=2,
        dot_delay=0.02,
    ) as router:
        cfg = _make_config(
            router.port,
            tmp_path,
            vendor_name="Cisco IOS",
            enable_command="enable",
            require_strict_success=False,
            commands=["copy ftp://192.168.1.100/c2960.bin flash:"],
            verify_command="show version",
            save_command="write memory",
        )
        res = RouterUpgrader(cfg, lambda *_: None, threading.Event()).upgrade_router("127.0.0.1")

    assert res.status == RouterStatus.SUCCESS
    assert res.vendor_name == "Cisco IOS"
    assert res.downloads_completed == 1
    assert router.reboot_prompt_answer == "n"
    assert "16.12.4" in res.verify_output
    assert res.config_saved == "Yes"


def test_custom_vendor_huawei_and_mikrotik_prompts(tmp_path: Path):
    # Huawei <HUAWEI> with use_enable=False
    with MockTelnetRouter(
        hostname="HUAWEI-PE1",
        prompt_style="huawei",
        no_enable_required=True,
        generic_commands=True,
        dot_chunks=2,
        dot_delay=0.02,
    ) as hw:
        cfg_hw = _make_config(
            hw.port,
            tmp_path,
            vendor_name="Huawei VRP",
            use_enable=False,
            require_strict_success=False,
            commands=["ftp 192.168.1.100"],
            verify_command="display version",
            save_command="save",
        )
        res_hw = RouterUpgrader(cfg_hw, lambda *_: None, threading.Event()).upgrade_router("127.0.0.1")
    assert res_hw.status == RouterStatus.SUCCESS
    assert res_hw.hostname == "HUAWEI-PE1"
    assert res_hw.config_saved == "Yes"

    # MikroTik [admin@MikroTik] > with use_enable=False
    with MockTelnetRouter(
        hostname="MikroTik-01",
        prompt_style="mikrotik",
        no_enable_required=True,
        generic_commands=True,
        dot_chunks=2,
        dot_delay=0.02,
    ) as mk:
        cfg_mk = _make_config(
            mk.port,
            tmp_path,
            vendor_name="MikroTik RouterOS",
            use_enable=False,
            require_strict_success=False,
            commands=["/tool fetch url=http://192.168.1.100/routeros.npk"],
            verify_command="/system resource print",
            run_save_command=False,
        )
        res_mk = RouterUpgrader(cfg_mk, lambda *_: None, threading.Event()).upgrade_router("127.0.0.1")
    assert res_mk.status == RouterStatus.SUCCESS
    assert res_mk.hostname == "admin@MikroTik-01"


def test_vendor_profiles_settings_persistence_and_legacy_migration(tmp_path: Path):
    # Legacy v1.1.0 settings.json without vendor_profiles or use_enable
    legacy_path = tmp_path / "legacy_settings.json"
    legacy_path.write_text(
        json.dumps(
            {
                "login_id": "legacy.noc",
                "routers_text": "10.0.0.1\n10.0.0.2",
                "commands_text": "download system ftp 10.0.0.9 u p slot 8 10.4.83.system.bin",
                "port": 23,
            }
        ),
        encoding="utf-8",
    )
    loaded_legacy = SettingsStore(legacy_path).load()
    assert loaded_legacy["login_id"] == "legacy.noc"
    assert loaded_legacy["routers_text"] == "10.0.0.1\n10.0.0.2"
    assert loaded_legacy["use_enable"] is True
    assert loaded_legacy["selected_vendor"] == DEFAULT_VENDOR_NAME
    assert any(p["name"] == DEFAULT_VENDOR_NAME for p in loaded_legacy["vendor_profiles"])

    # Saving custom vendor profile strips forbidden secret keys & preserves Default (LER)
    store_path = tmp_path / "v12_settings.json"
    store = SettingsStore(store_path)
    custom_dict = VendorProfile(
        name="Tejas Switch",
        commands=["upgrade os ftp 10.1.1.1 tejas.bin"],
        use_enable=False,
        verify_command="show version",
    ).to_dict()
    custom_dict["password"] = "SHOULD_NOT_SAVE"
    store.save(
        {
            "selected_vendor": "Tejas Switch",
            "vendor_profiles": [custom_dict],
            "login_password": "NOPE",
        }
    )
    raw = json.loads(store_path.read_text(encoding="utf-8"))
    assert "login_password" not in raw
    assert raw["vendor_profiles"][0]["name"] == DEFAULT_VENDOR_NAME
    assert any(p["name"] == "Tejas Switch" for p in raw["vendor_profiles"])
    assert "SHOULD_NOT_SAVE" not in store_path.read_text(encoding="utf-8")

    # Excel export appends Vendor as last column without shifting columns 2/3/14
    res = RouterResult(
        ip="10.0.0.5",
        hostname="TEJAS-01",
        status=RouterStatus.SUCCESS,
        vendor_name="Tejas Switch",
        downloads_completed=1,
        downloads_total=1,
    )
    xlsx = ReportExporter.export_report([res], tmp_path / "vendor_report.xlsx")
    wb = openpyxl.load_workbook(xlsx)
    ws = wb.active
    headers = [c.value for c in ws[1]]
    assert headers[-1] == "Vendor"
    assert ws.cell(row=2, column=3).value == "SUCCESS"
    assert ws.cell(row=2, column=len(headers)).value == "Tejas Switch"


def test_all_six_vendors_realistic_cli_end_to_end(tmp_path: Path):
    import socket
    import time

    class _ScriptedServer:
        def __init__(self, handler_fn):
            self._handler = handler_fn
            self._sock = None
            self._thread = None
            self.port = 0

        def __enter__(self):
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._sock.bind(("127.0.0.1", 0))
            self._sock.listen(2)
            self._sock.settimeout(3.0)
            self.port = self._sock.getsockname()[1]
            self._thread = threading.Thread(target=self._run, daemon=True)
            self._thread.start()
            return self

        def __exit__(self, exc_type, exc, tb):
            if self._sock:
                try:
                    self._sock.close()
                except OSError:
                    pass
            if self._thread:
                self._thread.join(timeout=2.0)

        def _run(self):
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            conn.settimeout(4.0)
            buf = bytearray()

            def recv_line():
                while b"\n" not in buf:
                    data = conn.recv(4096)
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

            def recv_space():
                while not buf:
                    data = conn.recv(4096)
                    if not data:
                        return None
                    buf.extend(data)
                return bytes([buf.pop(0)]).decode("utf-8", errors="replace")

            def send(text: str):
                conn.sendall(text.encode("utf-8"))

            try:
                self._handler(send, recv_line, recv_space)
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def ler_handler(send, recv_line, _recv_space):
        send("Login:")
        u = recv_line()
        send(f"{u}\r\nPassword:")
        recv_line()
        send("\r\nCYI-LER-112>")
        en = recv_line()
        send(f"{en}\r\nPassword:")
        recv_line()
        send("\r\nCYI-LER-112#")
        slots = {7: "10.4.82_20260422", 8: "10.4.82_20260422"}
        while True:
            cmd = recv_line()
            if cmd is None or cmd.lower() == "exit":
                break
            if cmd.startswith("download system ftp"):
                send("CYI-LER-112#download system ftp 192.168.1.100")
                time.sleep(0.02)
                send("\rCYI-LER-112#")
                time.sleep(0.02)
                send(f"${cmd[25:]}\r\nWaiting...\r\nStart ...\r\nGetting source file from server ..\r\n")
                send("." * 30 + "\r\nWriting file ..........\r\nSet successfully\r\n\r\n")
                send('WARNING:download system success, "boot [slot X] next-startup" may needed\r\nCYI-LER-112#')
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
                    f"  bootrom : 1.2.4\r\nCYI-LER-112#"
                )
            elif cmd == "write":
                send("write\r\nSave current configuration to flash? [y/n]: ")
                recv_line()
                send("\r\nBuilding configuration...\r\n[OK]\r\nCYI-LER-112#")

    cisco_reload_reply = []

    def cisco_handler(send, recv_line, recv_space):
        send("\r\nUser Access Verification\r\n\r\nUsername: ")
        recv_line()
        send("Password: ")
        recv_line()
        send("\r\nCORE-CISCO-9300>")
        recv_line()
        send("Password: ")
        ep = recv_line()
        assert ep == ""
        send("\r\nCORE-CISCO-9300#")
        while True:
            cmd = recv_line()
            if cmd is None or cmd.lower() == "exit":
                break
            if cmd.startswith("copy "):
                send(f"{cmd}\r\nDestination filename [c9300-17.9.4.bin]? ")
                assert recv_line() == ""
                send("\r\nDo you want to over write? [confirm]")
                assert recv_line() == ""
                send("\r\nAccessing ftp://192.168.1.100/c9300-17.9.4.bin...\r\n")
                send("!!!!!!!!!!!!\r\n512000000 bytes copied in 31.2 secs (0 errors)\r\n")
                send("Proceed with reload? [y/n]: ")
                cisco_reload_reply.append(recv_line())
                send("\r\nReload cancelled.\r\nCORE-CISCO-9300#")
            elif cmd == "show version":
                send("show version\r\nCisco IOS XE Software, Version 17.09.04a\r\n --More-- ")
                recv_space()
                send("\r\nSwitch Ports Model: C9300-48P\r\nCORE-CISCO-9300#")
            elif cmd == "write memory":
                send("write memory\r\nBuilding configuration...\r\n[OK]\r\nCORE-CISCO-9300#")

    def huawei_handler(send, recv_line, recv_space):
        send("Login authentication\r\n\r\nUsername:")
        recv_line()
        send("Password:")
        assert recv_line() == ""
        send("\r\n<HUAWEI-NE40E>")
        while True:
            cmd = recv_line()
            if cmd is None or cmd.lower() in ("exit", "quit"):
                break
            if cmd.startswith("startup system-software"):
                send(f"{cmd}\r\nInfo: Operating, please wait for a moment....done.\r\n")
                send("Info: Succeeded in setting the software for booting system.\r\n<HUAWEI-NE40E>")
            elif cmd == "display version":
                send("display version\r\nHuawei VRP Software, Version 8.220\r\n  ---- More ----")
                recv_space()
                send("\r\nNE40E-X8A uptime is 42 days\r\n<HUAWEI-NE40E>")
            elif cmd == "save":
                send("save\r\nAre you sure to continue?[Y/N]")
                assert recv_line().lower() == "y"
                send("\r\nPlease input the file name(*.cfg, *.zip)[vrpcfg.zip]:")
                assert recv_line() == ""
                send("\r\nInfo: Save the configuration successfully.\r\n<HUAWEI-NE40E>")

    def juniper_handler(send, recv_line, recv_space):
        send("login: ")
        recv_line()
        send("Password:")
        recv_line()
        send("\r\nadmin@MX480-CORE> ")
        while True:
            cmd = recv_line()
            if cmd is None or cmd.lower() == "exit":
                break
            if cmd.startswith("request system software add"):
                send(f"{cmd}\r\nFetching package...\r\nWARNING: A reboot is required to load the software.\r\nadmin@MX480-CORE> ")
            elif cmd == "show version":
                send("show version\r\nHostname: MX480-CORE\r\n---(more 50%)---")
                recv_space()
                send("\r\nJunos: 23.4R2.13\r\nadmin@MX480-CORE> ")

    def nokia_handler(send, recv_line, recv_space):
        send("Login: ")
        recv_line()
        send("Password: ")
        recv_line()
        send("\r\nA:SR7-PE01# ")
        while True:
            cmd = recv_line()
            if cmd is None or cmd.lower() == "exit":
                break
            if cmd.startswith("file copy"):
                send(f"{cmd}\r\nCopying file...\r\n100%\r\n1 file copied.\r\n*A:SR7-PE01# ")
            elif cmd == "show version":
                send("show version\r\nTiMOS-B-23.10.R2 Nokia 7750 SR\r\nPress any key to continue (Q to quit)")
                recv_space()
                send("\r\nCopyright (c) Nokia.\r\n*A:SR7-PE01# ")
            elif cmd == "admin save":
                send("admin save\r\nCompleted.\r\nA:SR7-PE01# ")

    def mikrotik_handler(send, recv_line, _recv_space):
        send("Login: ")
        recv_line()
        send("Password: ")
        assert recv_line() == ""
        send("\r\n\x1b[32mMikroTik v7.16\x1b[0m\r\n[admin@MikroTik-GW01] > ")
        while True:
            cmd = recv_line()
            if cmd is None or cmd.lower() in ("exit", "quit"):
                break
            if cmd.startswith("/tool fetch"):
                send(f"{cmd}\r\n      status: finished\r\n  downloaded: 14200KiB\r\n[admin@MikroTik-GW01] > ")
            elif cmd.startswith("/system resource"):
                send(f"{cmd}\r\n  version: 7.16 (stable)\r\n[admin@MikroTik-GW01] > ")

    scenarios = [
        (ler_handler, dict(
            vendor_name=DEFAULT_VENDOR_NAME, login_id="tele.engineer", login_password="LerLogin!1", enable_password="LerEnable!2",
            use_enable=True, enable_command="EN", commands=list(DEFAULT_COMMANDS),
            verify_startup=True, verify_command="", run_save_command=True, save_command="write", require_strict_success=True,
        )),
        (cisco_handler, dict(
            vendor_name="Cisco IOS / IOS-XE", login_id="noc.cisco", login_password="CiscoPass!1", enable_password="",
            use_enable=True, enable_command="enable", commands=["copy ftp://192.168.1.100/c9300-17.9.4.bin flash:"],
            verify_startup=True, verify_command="show version", run_save_command=True, save_command="write memory", require_strict_success=False,
        )),
        (huawei_handler, dict(
            vendor_name="Huawei VRP", login_id="noc.hw", login_password="", enable_password="",
            use_enable=False, enable_command="super", commands=["startup system-software vrp-v8220.cc"],
            verify_startup=True, verify_command="display version", run_save_command=True, save_command="save", require_strict_success=False,
        )),
        (juniper_handler, dict(
            vendor_name="Juniper Junos", login_id="admin", login_password="JunosPass!1", enable_password="",
            use_enable=False, enable_command="", commands=["request system software add ftp://192.168.1.100/junos-23.4.tgz"],
            verify_startup=True, verify_command="show version", run_save_command=False, save_command="", require_strict_success=False,
        )),
        (nokia_handler, dict(
            vendor_name="Nokia SR OS", login_id="admin", login_password="NokiaPass!1", enable_password="",
            use_enable=False, enable_command="", commands=["file copy ftp://192.168.1.100/both.tim cf3:\\"],
            verify_startup=True, verify_command="show version", run_save_command=True, save_command="admin save", require_strict_success=False,
        )),
        (mikrotik_handler, dict(
            vendor_name="MikroTik RouterOS", login_id="admin", login_password="", enable_password="",
            use_enable=False, enable_command="", commands=["/tool fetch url=http://192.168.1.100/routeros-7.16.npk"],
            verify_startup=True, verify_command="/system resource print", run_save_command=False, save_command="", require_strict_success=False,
        )),
    ]

    run_dir = ReportExporter.create_run_dir(tmp_path, "SIX_VENDORS")
    results = []
    for idx, (handler, cfg_kw) in enumerate(scenarios, start=1):
        with _ScriptedServer(handler) as srv:
            cfg = _make_config(srv.port, tmp_path, download_retries=0, **cfg_kw)
            res = RouterUpgrader(cfg, lambda *_: None, threading.Event()).upgrade_router("127.0.0.1")
            res.ip = f"10.10.0.{idx}"
            log_path = ReportExporter.save_router_log(run_dir, res)
            res.log_file = str(log_path)
            results.append(res)

            assert res.status == RouterStatus.SUCCESS, f"{cfg.vendor_name} failed: {res.error_message}"
            log_text = log_path.read_text(encoding="utf-8")
            for secret in cfg.secrets():
                assert secret not in log_text
            if res.verify_output:
                assert "--More--" not in res.verify_output
                assert "Press any key" not in res.verify_output

    assert cisco_reload_reply == ["n"]
    report_path = ReportExporter.export_report(results, run_dir / "six_vendors.xlsx")
    wb = openpyxl.load_workbook(report_path)
    ws = wb.active
    headers = [c.value for c in ws[1]]
    assert headers[-1] == "Vendor"
    vendors_in_sheet = [ws.cell(row=r, column=len(headers)).value for r in range(2, 8)]
    assert vendors_in_sheet == [
        DEFAULT_VENDOR_NAME,
        "Cisco IOS / IOS-XE",
        "Huawei VRP",
        "Juniper Junos",
        "Nokia SR OS",
        "MikroTik RouterOS",
    ]

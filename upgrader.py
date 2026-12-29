"""Single-router Telnet upgrade state machine and staggered parallel batch orchestrator."""

from __future__ import annotations

import copy
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set, Tuple

from models import (
    ExecutionMode,
    RouterResult,
    RouterStatus,
    SlotStartupInfo,
    UpgradeConfig,
    has_dangerous_reboot_command,
)
from parsers import (
    CONFIRM_PROMPT_RE,
    PAGINATION_RE,
    PASSWORD_PROMPT_RE,
    PRESS_ENTER_BANNER_RE,
    USERNAME_PROMPT_RE,
    detect_auth_error,
    detect_cli_error,
    detect_interactive_prompt,
    evaluate_command_output,
    extract_command_slot,
    extract_prompt,
    extract_slot_numbers,
    extract_target_version,
    matches_cli_prompt,
    matches_priv_prompt,
    parse_startup_output,
    redact_secrets,
    slot_has_version,
)
from simulator import LocalMockLERServer
from storage import ReportExporter
from telnet_client import TelnetClient, TelnetConnectionError, TelnetTimeoutError


class UpgradeError(Exception):
    """Raised when a router upgrade step fails or is aborted."""


def format_duration(seconds: float) -> str:
    """Format elapsed seconds cleanly (e.g. '12s', '02m 15s', '1h 05m 10s')."""
    total = max(0, int(round(seconds)))
    if total < 60:
        return f"{total}s"
    mins, secs = divmod(total, 60)
    if mins < 60:
        return f"{mins:02d}m {secs:02d}s"
    hours, mins = divmod(mins, 60)
    return f"{hours}h {mins:02d}m {secs:02d}s"


def check_tcp_reachability(ip: str, port: int = 23, timeout: float = 5.0) -> Tuple[bool, str]:
    """Quick TCP port connectivity test."""
    start = time.monotonic()
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            elapsed_ms = int((time.monotonic() - start) * 1000)
            return True, f"Port {port} open ({elapsed_ms} ms)"
    except socket.timeout:
        return False, f"Timeout after {timeout:.1f}s"
    except OSError as exc:
        return False, str(exc)


class RouterUpgrader:
    """Executes Telnet login, enable, skip checks, FTP OS downloads, verification, and save."""

    def __init__(
        self,
        config: UpgradeConfig,
        log_cb: Callable[[str, str, str], None],
        stop_event: threading.Event,
        update_cb: Optional[Callable[[RouterResult], None]] = None,
    ) -> None:
        self.config = config
        self._log_cb = log_cb
        self.stop_event = stop_event
        self.update_cb = update_cb
        self._secrets = config.secrets()

    def _emit_log(self, result: RouterResult, level: str, message: str) -> None:
        safe = redact_secrets(message, self._secrets)
        stamp = datetime.now().strftime("%H:%M:%S")
        result.transcript.append(f"[{stamp}] [{level}] {safe}")
        self._log_cb(result.ip, level, safe)

    def _append_raw_cli(self, result: RouterResult, text: str) -> None:
        if text:
            result.raw_cli_output.append(redact_secrets(text, self._secrets))

    def _emit_update(self, result: RouterResult) -> None:
        if self.update_cb:
            snapshot = copy.copy(result)
            snapshot.slot_results = dict(result.slot_results)
            self.update_cb(snapshot)

    def _set_step(self, result: RouterResult, step: str) -> None:
        result.current_step = step
        self._emit_update(result)

    def _check_stopped(self) -> None:
        if self.stop_event.is_set():
            raise UpgradeError("Stopped by user.")

    def upgrade_router(self, ip: str, result: Optional[RouterResult] = None) -> RouterResult:
        run_start = time.monotonic()
        res = result if result is not None else RouterResult(ip=ip)
        res.started_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        res.vendor_name = self.config.vendor_name
        res.status = RouterStatus.RUNNING
        res.downloads_completed = 0
        res.downloads_skipped = 0
        res.downloads_total = len(self.config.commands)
        res.duration_seconds = 0.0
        res.config_saved = "No"
        res.error_message = ""
        res.verify_output = ""
        res.slot_results.clear()
        res.raw_cli_output.clear()
        self._set_step(res, "Starting")

        to_check = list(self.config.commands)
        if self.config.use_enable and self.config.enable_command:
            to_check.append(self.config.enable_command)
        if self.config.run_save_command and self.config.save_command:
            to_check.append(self.config.save_command)
        if self.config.verify_startup and self.config.verify_command:
            to_check.append(self.config.verify_command)
        dangerous = has_dangerous_reboot_command(to_check)
        if dangerous:
            res.status = RouterStatus.FAILED
            res.error_message = f"Blocked dangerous command: {dangerous}"
            res.current_step = "Blocked"
            res.duration_seconds = round(time.monotonic() - run_start, 1)
            res.finished_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            self._emit_log(res, "ERROR", res.error_message)
            self._emit_update(res)
            return res

        try:
            if self.config.mode == ExecutionMode.DRY_RUN:
                self._run_dry_run(res)
            elif self.config.mode == ExecutionMode.SIMULATED:
                last_octet = res.ip.split(".")[-1] if "." in res.ip else "SIM"
                hostname = f"SIM-LER-{last_octet}"
                vendor_mode = "ler" if self.config.require_strict_success else "generic"
                with LocalMockLERServer(
                    hostname=hostname,
                    vendor_mode=vendor_mode,
                    use_enable=self.config.use_enable,
                ) as sim:
                    self._emit_log(
                        res,
                        "INFO",
                        f"[DUMMY RUN] Started local mock router '{hostname}' ({self.config.vendor_name}) on 127.0.0.1:{sim.port}",
                    )
                    self._run_live(res, connect_host="127.0.0.1", connect_port=sim.port)
            else:
                self._run_live(res)
        except UpgradeError as exc:
            if "Stopped by user" in str(exc):
                res.status = RouterStatus.STOPPED
                res.current_step = "Stopped"
                res.error_message = "Stopped by user."
                self._emit_log(res, "WARN", "Execution stopped by user.")
            else:
                res.status = RouterStatus.FAILED
                res.current_step = "Failed"
                res.error_message = redact_secrets(str(exc), self._secrets)
                self._emit_log(res, "ERROR", res.error_message)
        except (TelnetConnectionError, TelnetTimeoutError) as exc:
            res.status = RouterStatus.FAILED
            res.current_step = "Failed"
            res.error_message = redact_secrets(str(exc), self._secrets)
            self._emit_log(res, "ERROR", res.error_message)
        except Exception as exc:
            res.status = RouterStatus.FAILED
            res.current_step = "Failed"
            res.error_message = redact_secrets(f"Unexpected error: {exc}", self._secrets)
            self._emit_log(res, "ERROR", res.error_message)
        finally:
            res.duration_seconds = round(time.monotonic() - run_start, 1)
            res.finished_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            self._emit_update(res)

        return res

    def _run_dry_run(self, result: RouterResult) -> None:
        self._emit_log(result, "INFO", f"[DRY RUN] Vendor: {self.config.vendor_name}")
        self._emit_log(result, "INFO", f"[DRY RUN] Simulating Telnet upgrade for {result.ip}:{self.config.port}")
        self._set_step(result, "[DRY RUN] Connect & Login")
        self._check_stopped()
        result.hostname = f"SIM-{result.ip.split('.')[-1]}"
        login_pwd_label = "******" if self.config.login_password else "(empty -> press Enter)"
        self._emit_log(result, "INFO", f"[DRY RUN] Login ID: {self.config.login_id or '<empty>'} | Password: {login_pwd_label}")
        if self.config.use_enable:
            en_pwd_label = "******" if self.config.enable_password else "(empty -> press Enter)"
            self._emit_log(result, "CMD", f"[DRY RUN] {self.config.enable_command} | Enable Password: {en_pwd_label}")
        else:
            self._emit_log(result, "INFO", "[DRY RUN] Enable mode disabled (skipped).")

        simulated_targets: Dict[int, str] = {}
        for idx, cmd in enumerate(self.config.commands, start=1):
            self._check_stopped()
            self._set_step(result, f"[DRY RUN] Download {idx}/{len(self.config.commands)}")
            slot = extract_command_slot(cmd)
            ver = extract_target_version(cmd)
            if slot is not None and ver is not None:
                simulated_targets[slot] = ver
                if self.config.skip_if_already_upgraded:
                    self._emit_log(result, "INFO", f"[DRY RUN] Would pre-check slot {slot} for version {ver}")
            self._emit_log(result, "CMD", f"[DRY RUN] {cmd}")
            self._emit_log(result, "INFO", f"[DRY RUN] Waiting... -> Transfer -> Complete")
            time.sleep(0.03)
            result.downloads_completed = idx
            self._emit_log(result, "OK", f"[DRY RUN] Command {idx} validated.")

        if self.config.verify_startup:
            slots = extract_slot_numbers(self.config.commands)
            if self.config.verify_command.strip():
                self._check_stopped()
                self._set_step(result, "[DRY RUN] Verify")
                self._emit_log(result, "CMD", f"[DRY RUN] {self.config.verify_command.strip()}")
                result.verify_output = "Simulated verification OK"
                self._emit_log(result, "OK", "[DRY RUN] Verification command validated.")
            elif slots:
                for slot in slots:
                    self._check_stopped()
                    self._set_step(result, f"[DRY RUN] Verify slot {slot}")
                    self._emit_log(result, "CMD", f"[DRY RUN] sh startup slot {slot}")
                    target_ver = simulated_targets.get(slot, "10.4.83")
                    result.slot_results[slot] = SlotStartupInfo(
                        slot_id=slot,
                        current_version="10.4.82_20260422",
                        nextstartup_version=f"{target_ver}_simulated",
                        bootrom_version="1.2.4",
                    )
                    self._emit_log(
                        result,
                        "OK",
                        f"[DRY RUN] Slot {slot}: current=10.4.82_20260422, "
                        f"nextstartup={target_ver}_simulated, bootrom=1.2.4",
                    )

        if self.config.run_save_command and self.config.save_command.strip():
            self._check_stopped()
            self._set_step(result, "[DRY RUN] Save config")
            self._emit_log(result, "CMD", f"[DRY RUN] {self.config.save_command.strip()}")
            result.config_saved = "Simulated"

        result.status = RouterStatus.DRY_RUN_OK
        result.current_step = "Dry run complete"
        self._emit_log(result, "OK", "[DRY RUN] Completed cleanly. No changes sent to router.")

    def _run_live(
        self,
        result: RouterResult,
        connect_host: Optional[str] = None,
        connect_port: Optional[int] = None,
    ) -> None:
        self._check_stopped()
        target_host = connect_host or result.ip
        target_port = connect_port if connect_port is not None else self.config.port
        self._set_step(result, f"Connecting :{target_port}")
        self._emit_log(result, "INFO", f"Connecting via Telnet to {target_host}:{target_port}...")

        client = TelnetClient(target_host, target_port, timeout=self.config.connect_timeout)
        try:
            client.connect()
            self._emit_log(result, "INFO", f"Connected to {target_host}:{target_port}.")

            hostname, active_prompt_char = self._login_and_enable(client, result)
            result.hostname = hostname
            prompt_chars = "#" if (self.config.require_strict_success and active_prompt_char == "#") else "#>$]"
            self._emit_log(result, "OK", f"CLI session ready ({self.config.vendor_name}): {hostname}{active_prompt_char}")

            verified_slots: Dict[int, SlotStartupInfo] = {}
            downloaded_slots: Set[int] = set()
            expected_slot_versions: Dict[int, str] = {}
            total = len(self.config.commands)

            for idx, cmd in enumerate(self.config.commands, start=1):
                self._check_stopped()
                slot = extract_command_slot(cmd)
                target_ver = extract_target_version(cmd)

                if self.config.skip_if_already_upgraded and slot is not None and target_ver is not None:
                    if slot not in verified_slots:
                        info = self._query_slot_startup(
                            client, result, hostname, slot, f"Pre-checking slot {slot}", prompt_chars=prompt_chars
                        )
                        verified_slots[slot] = info
                    role = slot_has_version(verified_slots[slot], target_ver)
                    if role is not None:
                        result.downloads_skipped += 1
                        result.downloads_completed += 1
                        ver_label = (
                            verified_slots[slot].current_version
                            if role == "current"
                            else verified_slots[slot].nextstartup_version
                        )
                        self._emit_log(
                            result,
                            "OK",
                            f"Slot {slot} already has {ver_label} ({role}) — skipping download {idx}/{total}.",
                        )
                        self._emit_update(result)
                        continue

                self._run_download_command_with_retries(
                    client, result, cmd, idx, total, hostname, prompt_chars=prompt_chars
                )
                if slot is not None:
                    downloaded_slots.add(slot)
                    if target_ver:
                        expected_slot_versions[slot] = target_ver

            if self.config.verify_startup:
                self._check_stopped()
                custom_verify = self.config.verify_command.strip()
                if custom_verify:
                    self._run_verify_command(client, result, hostname, prompt_chars, custom_verify)
                else:
                    slots = extract_slot_numbers(self.config.commands)
                    if not slots:
                        self._emit_log(
                            result,
                            "INFO",
                            "No slot numbers or verify command configured — skipping verification.",
                        )
                    for slot in slots:
                        if slot in downloaded_slots or slot not in verified_slots:
                            self._check_stopped()
                            info = self._query_slot_startup(
                                client, result, hostname, slot, f"Verifying slot {slot}", prompt_chars=prompt_chars
                            )
                            verified_slots[slot] = info
                        info = verified_slots[slot]
                        expected_ver = expected_slot_versions.get(slot)
                        if slot in downloaded_slots and expected_ver:
                            if slot_has_version(info, expected_ver) is None:
                                raise UpgradeError(
                                    f"Slot {slot} verification failed: nextstartup is "
                                    f"'{info.nextstartup_version or 'N/A'}', expected '{expected_ver}' "
                                    f"('boot slot {slot} next-startup' may be needed)."
                                )
                            self._emit_log(
                                result,
                                "OK",
                                f"Verified Slot {slot} matches target version {expected_ver}.",
                            )

            if total > 0 and result.downloads_skipped == total:
                result.config_saved = "Skipped (up to date)"
                self._emit_log(result, "INFO", "All slots already up to date; skipping router save.")
            elif self.config.run_save_command and self.config.save_command.strip():
                self._check_stopped()
                self._save_router_config(client, result, hostname, prompt_chars=prompt_chars)

            result.status = RouterStatus.SUCCESS
            if total > 0 and result.downloads_skipped == total:
                result.current_step = "Already up to date"
            elif result.downloads_skipped > 0:
                result.current_step = f"Completed ({result.downloads_skipped} skipped)"
            else:
                result.current_step = "Completed"
            self._emit_log(result, "OK", f"Upgrade workflow completed for {hostname} ({result.ip}).")
            try:
                client.send_line("exit")
            except Exception:
                pass
        finally:
            client.close()

    def _wait_for(
        self,
        client: TelnetClient,
        predicate: Callable[[str], bool],
        idle_timeout: float,
        max_timeout: float,
        on_chunk: Optional[Callable[[str], None]] = None,
        on_tick: Optional[Callable[[float], None]] = None,
        handle_pagination: bool = True,
        wake_after: Optional[float] = None,
        after_first_newline: bool = False,
        settle_predicate: Optional[Callable[[str], bool]] = None,
        settle_seconds: float = 0.5,
        pre_newline_settle_predicate: Optional[Callable[[str], bool]] = None,
    ) -> str:
        start = time.monotonic()
        last_activity = start
        woke = False
        chunks: List[str] = []
        tail = ""
        seen_newline = False
        post_echo_tail = ""
        tail_limit = 1024

        while True:
            self._check_stopped()
            chunk = client.read_available()
            now = time.monotonic()

            if chunk:
                last_activity = now
                chunks.append(chunk)
                tail = (tail + chunk)[-tail_limit:]

                if after_first_newline:
                    if not seen_newline:
                        if "\n" in chunk:
                            seen_newline = True
                            post_echo_tail = chunk.split("\n", 1)[1][-tail_limit:]
                    else:
                        post_echo_tail = (post_echo_tail + chunk)[-tail_limit:]

                if on_chunk:
                    on_chunk(chunk)

                if handle_pagination and PAGINATION_RE.search(tail[-120:]):
                    tail = PAGINATION_RE.sub("", tail)
                    if seen_newline:
                        post_echo_tail = PAGINATION_RE.sub("", post_echo_tail)
                    client.send_space()
                    last_activity = time.monotonic()

                if after_first_newline:
                    if seen_newline and predicate(post_echo_tail):
                        return "".join(chunks)
                elif predicate(tail):
                    return "".join(chunks)
            elif settle_predicate is not None and (now - last_activity) >= settle_seconds:
                if after_first_newline and not seen_newline:
                    if pre_newline_settle_predicate is not None and pre_newline_settle_predicate(tail):
                        return "".join(chunks)
                else:
                    target = post_echo_tail if after_first_newline else tail
                    if settle_predicate(target):
                        return "".join(chunks)

            if on_tick:
                on_tick(now)

            if wake_after is not None and not woke and not chunks and (now - start) >= wake_after:
                woke = True
                client.send_line("")
                last_activity = now

            if (now - last_activity) > idle_timeout:
                raise TelnetTimeoutError(
                    f"Idle timeout after {idle_timeout:.0f}s waiting for router output."
                )
            if (now - start) > max_timeout:
                raise TelnetTimeoutError(
                    f"Maximum timeout after {max_timeout:.0f}s waiting for router operation."
                )

    def _login_and_enable(self, client: TelnetClient, result: RouterResult) -> Tuple[str, str]:
        self._set_step(result, "Waiting for Login")
        self._emit_log(result, "INFO", "Waiting for Login prompt...")

        def login_or_ready(buf: str) -> bool:
            return bool(
                USERNAME_PROMPT_RE.search(buf)
                or PASSWORD_PROMPT_RE.search(buf)
                or PRESS_ENTER_BANNER_RE.search(buf)
                or extract_prompt(buf)
            )

        banner = self._wait_for(
            client,
            login_or_ready,
            idle_timeout=self.config.command_timeout,
            max_timeout=self.config.command_timeout * 2,
            wake_after=2.0,
        )
        self._append_raw_cli(result, banner)

        if (
            PRESS_ENTER_BANNER_RE.search(banner)
            and not USERNAME_PROMPT_RE.search(banner)
            and not PASSWORD_PROMPT_RE.search(banner)
            and not extract_prompt(banner)
        ):
            self._emit_log(result, "INFO", "Banner 'Press Enter/Return' detected -> pressing Enter")
            client.send_line("")
            banner = self._wait_for(
                client,
                lambda b: bool(USERNAME_PROMPT_RE.search(b) or PASSWORD_PROMPT_RE.search(b) or extract_prompt(b)),
                idle_timeout=self.config.command_timeout,
                max_timeout=self.config.command_timeout * 2,
            )
            self._append_raw_cli(result, banner)

        if USERNAME_PROMPT_RE.search(banner):
            self._set_step(result, "Sending Login ID")
            if self.config.login_id:
                self._emit_log(result, "INFO", f"Sending Login ID: {self.config.login_id}")
            else:
                self._emit_log(result, "INFO", "Login ID empty -> pressing Enter")
            client.send_line(self.config.login_id)
            banner = self._wait_for(
                client,
                lambda b: bool(PASSWORD_PROMPT_RE.search(b) or detect_auth_error(b) or extract_prompt(b)),
                idle_timeout=self.config.command_timeout,
                max_timeout=self.config.command_timeout * 2,
            )
            self._append_raw_cli(result, banner)
            auth_err = detect_auth_error(banner)
            if auth_err:
                raise UpgradeError(f"Login failed: {auth_err}")

        if PASSWORD_PROMPT_RE.search(banner):
            self._set_step(result, "Sending Login Password")
            if self.config.login_password:
                self._emit_log(result, "INFO", "Sending Login Password: ******")
                client.send_line(self.config.login_password)
            else:
                self._emit_log(result, "INFO", "Login Password empty -> pressing Enter")
                client.send_line("")
            after_pwd = self._wait_for(
                client,
                lambda b: bool(
                    extract_prompt(b)
                    or detect_auth_error(b)
                    or USERNAME_PROMPT_RE.search(b)
                    or PASSWORD_PROMPT_RE.search(b)
                ),
                idle_timeout=self.config.command_timeout,
                max_timeout=self.config.command_timeout * 2,
            )
            self._append_raw_cli(result, after_pwd)
            auth_err = detect_auth_error(after_pwd)
            if auth_err:
                raise UpgradeError(f"Authentication failed: {auth_err}")
            if USERNAME_PROMPT_RE.search(after_pwd) or PASSWORD_PROMPT_RE.search(after_pwd):
                raise UpgradeError("Authentication failed: invalid login ID or password.")
            prompt_info = extract_prompt(after_pwd)
        else:
            prompt_info = extract_prompt(banner)

        if not prompt_info:
            raise UpgradeError("Failed to detect router CLI prompt after login.")

        hostname, mode_char = prompt_info
        result.hostname = hostname
        self._emit_update(result)

        if not self.config.use_enable:
            self._emit_log(result, "INFO", f"Enable mode disabled — continuing at {hostname}{mode_char}")
            return hostname, mode_char

        if mode_char == "#":
            return hostname, "#"

        enable_cmd = self.config.enable_command.strip() or "EN"
        self._set_step(result, f"Entering enable ({enable_cmd})")
        self._emit_log(result, "CMD", f"{hostname}{mode_char} {enable_cmd}")
        client.send_line(enable_cmd)

        en_out = self._wait_for(
            client,
            lambda b: bool(
                PASSWORD_PROMPT_RE.search(b)
                or matches_cli_prompt(b, hostname, "#]")
                or detect_auth_error(b)
                or detect_cli_error(b)
            ),
            idle_timeout=self.config.command_timeout,
            max_timeout=self.config.command_timeout * 2,
        )
        self._append_raw_cli(result, en_out)
        if detect_auth_error(en_out):
            raise UpgradeError(f"Enable failed: {detect_auth_error(en_out)}")
        if detect_cli_error(en_out):
            raise UpgradeError(f"Enable command error: {detect_cli_error(en_out)}")

        if PASSWORD_PROMPT_RE.search(en_out):
            self._set_step(result, "Sending Enable Password")
            if self.config.enable_password:
                self._emit_log(result, "INFO", "Sending Enable Password: ******")
                client.send_line(self.config.enable_password)
            else:
                self._emit_log(result, "INFO", "Enable Password empty -> pressing Enter")
                client.send_line("")
            en_after = self._wait_for(
                client,
                lambda b: bool(
                    matches_cli_prompt(b, hostname, "#]")
                    or detect_auth_error(b)
                    or PASSWORD_PROMPT_RE.search(b)
                    or (extract_prompt(b) is not None and extract_prompt(b)[1] == ">")
                ),
                idle_timeout=self.config.command_timeout,
                max_timeout=self.config.command_timeout * 2,
            )
            self._append_raw_cli(result, en_after)
            if detect_auth_error(en_after):
                raise UpgradeError(f"Enable authentication failed: {detect_auth_error(en_after)}")
            if PASSWORD_PROMPT_RE.search(en_after):
                raise UpgradeError("Enable authentication failed: invalid enable password.")
            if not matches_cli_prompt(en_after, hostname, "#]"):
                raise UpgradeError("Failed to enter privileged '#' mode after enable password.")
            final_char = "]" if en_after.rstrip().endswith("]") else "#"
            return hostname, final_char

        final_char = "]" if en_out.rstrip().endswith("]") else "#"
        return hostname, final_char

    def _run_download_command_with_retries(
        self,
        client: TelnetClient,
        result: RouterResult,
        cmd: str,
        idx: int,
        total: int,
        hostname: str,
        prompt_chars: str = "#",
    ) -> None:
        max_attempts = max(1, 1 + max(0, int(self.config.download_retries)))
        for attempt in range(1, max_attempts + 1):
            try:
                self._run_download_command(client, result, cmd, idx, total, hostname, prompt_chars=prompt_chars)
                return
            except UpgradeError as exc:
                if "Stopped by user" in str(exc) or attempt >= max_attempts or not client.is_connected:
                    raise
                self._emit_log(
                    result,
                    "WARN",
                    f"Download {idx}/{total} failed (attempt {attempt}/{max_attempts}): {exc} — retrying in 2s...",
                )
                self._set_step(result, f"DL {idx}/{total}: retrying ({attempt + 1}/{max_attempts})")
                if self.stop_event.wait(2.0):
                    raise UpgradeError("Stopped by user.")

    def _run_download_command(
        self,
        client: TelnetClient,
        result: RouterResult,
        cmd: str,
        idx: int,
        total: int,
        hostname: str,
        prompt_chars: str = "#",
    ) -> None:
        dl_start = time.monotonic()
        phase = "Starting"
        last_step_update = dl_start
        self._set_step(result, f"DL {idx}/{total}: {phase} (0s)")
        self._emit_log(result, "CMD", f"[{idx}/{total}] {cmd}")
        client.send_line(cmd)

        pending_line = ""
        dot_count = 0
        last_dot_report = dl_start
        saw_response = False

        progress_char_set = set(".!#OC*=-")
        response_markers = (
            "waiting",
            "start",
            "getting source file",
            "writing file",
            "set successfully",
            "copying",
            "copied",
            "bytes",
            "transfer",
            "extract",
            "install",
            "verif",
            "complete",
            "error",
            "fail",
            "%",
        )

        def update_phase(new_phase: str, force: bool = False) -> None:
            nonlocal phase, last_step_update
            now = time.monotonic()
            changed = new_phase != phase
            if changed:
                phase = new_phase
            if changed or force or (now - last_step_update >= 2.0):
                last_step_update = now
                self._set_step(result, f"DL {idx}/{total}: {phase} ({format_duration(now - dl_start)})")

        def inspect_line(stripped: str) -> None:
            low = stripped.lower()
            if "writing file" in low or "flashing" in low:
                update_phase("Writing flash", force=True)
            elif "install" in low or "extract" in low:
                update_phase("Installing", force=True)
            elif (
                "getting source file" in low
                or "transfer" in low
                or "copying" in low
                or low.startswith(("waiting", "start"))
            ):
                update_phase("Transferring", force=True)

        def on_chunk(chunk: str) -> None:
            nonlocal pending_line, dot_count, last_dot_report, saw_response
            pending_line += chunk
            while "\n" in pending_line:
                line, pending_line = pending_line.split("\n", 1)
                stripped = line.strip()
                if not stripped:
                    continue
                if set(stripped) <= progress_char_set:
                    saw_response = True
                    dot_count += len(stripped)
                    continue
                if stripped.startswith(hostname + "#") or cmd in stripped:
                    continue
                saw_response = True
                inspect_line(stripped)
                self._emit_log(result, "INFO", stripped)

            pending_stripped = pending_line.strip()
            if pending_stripped:
                pending_low = pending_stripped.lower()
                if any(marker in pending_low for marker in response_markers):
                    saw_response = True
                if "writing file" in pending_low or "flashing" in pending_low:
                    update_phase("Writing flash", force=True)
                elif "install" in pending_low or "extract" in pending_low:
                    update_phase("Installing")
                elif "getting source file" in pending_low or "transfer" in pending_low or pending_low.startswith("waiting"):
                    update_phase("Transferring")
                elif set(pending_stripped) <= progress_char_set:
                    saw_response = True
                    now = time.monotonic()
                    if phase == "Starting":
                        update_phase("Transferring")
                    if now - last_dot_report >= 5.0:
                        total_dots = dot_count + len(pending_stripped)
                        self._emit_log(
                            result,
                            "INFO",
                            f"{phase}... ({total_dots} progress chars, {format_duration(now - dl_start)})",
                        )
                        last_dot_report = now

        def on_tick(now: float) -> None:
            if now - last_step_update >= 2.0:
                update_phase(phase, force=True)

        accumulated_parts: List[str] = []
        prompts_answered = 0
        first_wait = True

        while True:
            segment = self._wait_for(
                client,
                lambda post_tail: saw_response and matches_cli_prompt(post_tail, hostname, prompt_chars),
                idle_timeout=self.config.download_idle_timeout,
                max_timeout=self.config.download_max_timeout,
                on_chunk=on_chunk,
                on_tick=on_tick,
                after_first_newline=first_wait,
                settle_predicate=lambda post_tail: (
                    matches_cli_prompt(post_tail, hostname, prompt_chars)
                    or (detect_interactive_prompt(post_tail) is not None)
                ),
                settle_seconds=0.5,
                pre_newline_settle_predicate=lambda raw_tail: detect_interactive_prompt(raw_tail) is not None,
            )
            first_wait = False
            accumulated_parts.append(segment)
            self._append_raw_cli(result, segment)

            if matches_cli_prompt(segment, hostname, prompt_chars):
                break

            prompt_action = detect_interactive_prompt(segment)
            if prompt_action is not None and prompts_answered < 8:
                reply, desc = prompt_action
                prompts_answered += 1
                label = "<Enter>" if reply == "" else repr(reply)
                self._emit_log(result, "INFO", f"Interactive {desc} detected -> sending {label}")
                client.send_line(reply)
                saw_response = True
                pending_line = ""
                continue
            break

        output = "".join(accumulated_parts)
        if "\n" in output:
            first_line, rest = output.split("\n", 1)
            cmd_head = cmd.strip().split()[0].lower() if cmd.strip() else ""
            first_low = first_line.lower()
            is_echo = (
                (bool(cmd_head) and cmd_head in first_low)
                or matches_cli_prompt(first_line, hostname, prompt_chars)
                or first_low.lstrip().startswith(hostname.lower())
            )
            body = rest if is_echo else output
        else:
            body = output
        ok, reason = evaluate_command_output(
            body,
            strict_ler=self.config.require_strict_success,
            success_pattern=self.config.success_pattern,
        )
        if not ok:
            raise UpgradeError(f"Download {idx}/{total} failed: {reason}")

        result.downloads_completed = idx
        elapsed = format_duration(time.monotonic() - dl_start)
        self._emit_update(result)
        self._emit_log(result, "OK", f"Download {idx}/{total} succeeded in {elapsed}.")

    def _query_slot_startup(
        self,
        client: TelnetClient,
        result: RouterResult,
        hostname: str,
        slot: int,
        step_label: str,
        prompt_chars: str = "#",
    ) -> SlotStartupInfo:
        cmd = f"sh startup slot {slot}"
        self._set_step(result, step_label)
        self._emit_log(result, "CMD", cmd)
        client.send_line(cmd)
        raw = self._wait_for(
            client,
            lambda tail: matches_cli_prompt(tail, hostname, prompt_chars),
            idle_timeout=self.config.command_timeout,
            max_timeout=self.config.command_timeout * 2,
            after_first_newline=False,
        )
        self._append_raw_cli(result, raw)
        info = parse_startup_output(raw, expected_slot=slot)
        result.slot_results[slot] = info
        cli_err = detect_cli_error(raw)
        if cli_err:
            self._emit_log(result, "WARN", f"Slot {info.slot_id} startup query returned error: {cli_err}")
        elif not info.current_version and not info.nextstartup_version:
            self._emit_log(
                result,
                "WARN",
                f"Slot {info.slot_id}: could not parse current/nextstartup versions from output.",
            )
        else:
            self._emit_log(
                result,
                "OK",
                f"Slot {info.slot_id}: current={info.current_version or 'N/A'}, "
                f"nextstartup={info.nextstartup_version or 'N/A'}, "
                f"bootrom={info.bootrom_version or 'N/A'}",
            )
        self._emit_update(result)
        return info

    def _run_verify_command(
        self,
        client: TelnetClient,
        result: RouterResult,
        hostname: str,
        prompt_chars: str,
        verify_cmd: str,
    ) -> None:
        self._set_step(result, f"Verifying ({verify_cmd})")
        self._emit_log(result, "CMD", verify_cmd)
        client.send_line(verify_cmd)
        raw = self._wait_for(
            client,
            lambda tail: matches_cli_prompt(tail, hostname, prompt_chars),
            idle_timeout=self.config.command_timeout,
            max_timeout=self.config.command_timeout * 2,
            after_first_newline=False,
        )
        self._append_raw_cli(result, raw)
        cli_err = detect_cli_error(raw)
        if cli_err:
            self._emit_log(result, "WARN", f"Verify command '{verify_cmd}' returned error: {cli_err}")
            return

        body_lines: List[str] = []
        for ln in raw.splitlines():
            cleaned = PAGINATION_RE.sub("", ln).strip()
            if (
                cleaned
                and cleaned != verify_cmd
                and not matches_cli_prompt(cleaned, hostname, prompt_chars)
            ):
                body_lines.append(cleaned)
        result.verify_output = "\n".join(body_lines)
        preview = " | ".join(body_lines[:2]) if body_lines else "OK"
        self._emit_log(result, "OK", f"Verify ({verify_cmd}): {preview[:160]}")
        self._emit_update(result)

    def _save_router_config(
        self,
        client: TelnetClient,
        result: RouterResult,
        hostname: str,
        prompt_chars: str = "#",
    ) -> None:
        save_cmd = self.config.save_command.strip()
        self._set_step(result, f"Saving ({save_cmd})")
        self._emit_log(result, "CMD", save_cmd)
        client.send_line(save_cmd)

        save_idle = max(self.config.command_timeout, 60.0)
        save_max = max(self.config.command_timeout * 3, 180.0)
        accumulated = ""
        prompts_answered = 0
        for _ in range(6):
            chunk = self._wait_for(
                client,
                lambda b: matches_cli_prompt(b, hostname, prompt_chars) or (detect_interactive_prompt(b) is not None),
                idle_timeout=save_idle,
                max_timeout=save_max,
                after_first_newline=False,
            )
            self._append_raw_cli(result, chunk)
            accumulated += chunk
            if matches_cli_prompt(chunk, hostname, prompt_chars):
                break
            prompt_action = detect_interactive_prompt(chunk)
            if prompt_action is not None and prompts_answered < 5:
                reply, desc = prompt_action
                prompts_answered += 1
                label = "<Enter>" if reply == "" else repr(reply)
                self._emit_log(result, "INFO", f"Save {desc} detected -> sending {label}")
                client.send_line(reply)
                continue
            break

        err = detect_cli_error(accumulated)
        if err:
            raise UpgradeError(f"Save command '{save_cmd}' failed: {err}")

        result.config_saved = "Yes"
        self._emit_log(result, "OK", f"Configuration saved on router via '{save_cmd}'.")


class BatchUpgradeRunner:
    """Runs reachability checks or staggered parallel upgrades across many routers."""

    def __init__(
        self,
        config: UpgradeConfig,
        log_cb: Callable[[str, str, str], None],
        stop_event: threading.Event,
        update_cb: Optional[Callable[[RouterResult], None]] = None,
    ) -> None:
        self.config = config
        self.log_cb = log_cb
        self.stop_event = stop_event
        self.update_cb = update_cb

    def run_upgrades(
        self,
        run_dir: Optional[Path] = None,
        auto_save_logs: bool = True,
        export_excel: bool = True,
    ) -> Tuple[List[RouterResult], Optional[Path]]:
        unique_routers = list(dict.fromkeys(self.config.routers))
        results_by_ip = {ip: RouterResult(ip=ip, downloads_total=len(self.config.commands)) for ip in unique_routers}
        max_workers = max(1, min(int(self.config.max_workers), 50))
        stagger = max(0.0, float(self.config.stagger_delay))
        launch_lock = threading.Lock()
        next_launch = [time.monotonic()]

        def wait_stagger_slot(ip: str, res: RouterResult) -> bool:
            if stagger <= 0.0:
                return True
            with launch_lock:
                now = time.monotonic()
                scheduled = max(now, next_launch[0])
                next_launch[0] = scheduled + stagger
                delay = scheduled - now
            if delay > 0.05:
                res.current_step = f"Stagger wait ({delay:.1f}s)"
                if self.update_cb:
                    self.update_cb(res)
                if self.stop_event.wait(delay):
                    res.status = RouterStatus.STOPPED
                    res.current_step = "Stopped"
                    res.error_message = "Stopped by user."
                    res.finished_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    self.log_cb(ip, "WARN", "Stopped during stagger wait.")
                    if self.update_cb:
                        self.update_cb(res)
                    return False
            return True

        def worker(ip: str) -> RouterResult:
            res = results_by_ip[ip]
            if self.stop_event.is_set():
                res.status = RouterStatus.STOPPED
                res.current_step = "Stopped"
                res.error_message = "Stopped by user."
                res.finished_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                self.log_cb(ip, "WARN", "Stopped before starting.")
                if self.update_cb:
                    self.update_cb(res)
                return res
            if not wait_stagger_slot(ip, res):
                return res
            upgrader = RouterUpgrader(self.config, self.log_cb, self.stop_event, self.update_cb)
            res = upgrader.upgrade_router(ip, res)
            if auto_save_logs and run_dir is not None:
                try:
                    log_path = ReportExporter.save_router_log(run_dir, res)
                    res.log_file = str(log_path)
                    if self.update_cb:
                        self.update_cb(res)
                except OSError as exc:
                    self.log_cb(ip, "WARN", f"Could not write router log file: {exc}")
            return res

        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = [pool.submit(worker, ip) for ip in unique_routers]
            for fut in as_completed(futures):
                fut.result()

        ordered = [results_by_ip[ip] for ip in unique_routers]
        report_path: Optional[Path] = None
        if export_excel and run_dir is not None and ordered:
            target = run_dir / "upgrade_report.xlsx"
            try:
                report_path = ReportExporter.export_report(ordered, target)
            except OSError as exc:
                self.log_cb("SYSTEM", "ERROR", f"Failed to export Excel report: {exc}")
        return ordered, report_path

    def run_reachability_checks(self) -> List[RouterResult]:
        unique_routers = list(dict.fromkeys(self.config.routers))
        results_by_ip = {ip: RouterResult(ip=ip) for ip in unique_routers}
        max_workers = max(1, min(int(self.config.max_workers), 50))

        def worker(ip: str) -> RouterResult:
            res = results_by_ip[ip]
            if self.stop_event.is_set():
                res.status = RouterStatus.STOPPED
                res.current_step = "Stopped"
                if self.update_cb:
                    self.update_cb(res)
                return res
            res.started_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            res.current_step = f"Testing :{self.config.port}"
            if self.update_cb:
                self.update_cb(res)
            ok, detail = check_tcp_reachability(ip, self.config.port, timeout=self.config.connect_timeout)
            res.status = RouterStatus.REACHABLE if ok else RouterStatus.UNREACHABLE
            res.current_step = detail
            res.error_message = "" if ok else detail
            res.finished_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            self.log_cb(ip, "OK" if ok else "ERROR", f"Connectivity check: {detail}")
            if self.update_cb:
                self.update_cb(res)
            return res

        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = [pool.submit(worker, ip) for ip in unique_routers]
            for fut in as_completed(futures):
                fut.result()

        return [results_by_ip[ip] for ip in unique_routers]

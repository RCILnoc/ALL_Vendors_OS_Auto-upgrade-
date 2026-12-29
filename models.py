"""Data models, defaults, and input validators for Router OS Auto-Upgrader."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


APP_NAME = "All Vendor OS Auto-Upgrader"
APP_VERSION = "2.0.0"

DEFAULT_VENDOR_NAME = "Default (LER)"

DEFAULT_COMMANDS: List[str] = [
    "download system ftp 192.168.1.100 upgrade upg4Ftp# slot 8 10.4.83.system.bin",
    "download system ftp 192.168.1.100 upgrade upg4Ftp# slot 7 10.4.83.system.bin",
]

DANGEROUS_COMMAND_RE = re.compile(r"(?:^|[;&|]\s*)(?:reboot|reload|reset)\b", re.IGNORECASE)


class ExecutionMode(str, Enum):
    DRY_RUN = "DRY_RUN"
    SIMULATED = "SIMULATED"
    LIVE = "LIVE"


class RouterStatus(str, Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    SUCCESS = "SUCCESS"
    DRY_RUN_OK = "DRY-RUN OK"
    FAILED = "FAILED"
    STOPPED = "STOPPED"
    REACHABLE = "REACHABLE"
    UNREACHABLE = "UNREACHABLE"


@dataclass
class SlotStartupInfo:
    slot_id: int
    current_version: str = ""
    nextstartup_version: str = ""
    bootrom_version: str = ""
    raw_output: str = ""


@dataclass
class VendorProfile:
    name: str
    commands: List[str] = field(default_factory=list)
    port: int = 23
    use_enable: bool = True
    enable_command: str = "EN"
    verify_startup: bool = False
    verify_command: str = ""
    skip_if_already_upgraded: bool = False
    run_save_command: bool = True
    save_command: str = "write"
    require_strict_success: bool = False
    success_pattern: str = ""
    builtin: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "commands": list(self.commands),
            "port": int(self.port),
            "use_enable": bool(self.use_enable),
            "enable_command": str(self.enable_command),
            "verify_startup": bool(self.verify_startup),
            "verify_command": str(self.verify_command),
            "skip_if_already_upgraded": bool(self.skip_if_already_upgraded),
            "run_save_command": bool(self.run_save_command),
            "save_command": str(self.save_command),
            "require_strict_success": bool(self.require_strict_success),
            "success_pattern": str(self.success_pattern),
            "builtin": bool(self.builtin),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> Optional["VendorProfile"]:
        if not isinstance(data, dict):
            return None
        raw_name = data.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            return None
        name = raw_name.strip()

        raw_cmds = data.get("commands", [])
        commands: List[str] = []
        if isinstance(raw_cmds, str):
            commands = [line.rstrip() for line in raw_cmds.splitlines() if line.strip()]
        elif isinstance(raw_cmds, list):
            commands = [str(c).rstrip() for c in raw_cmds if str(c).strip()]

        try:
            port = int(data.get("port", 23))
            if not (1 <= port <= 65535):
                port = 23
        except (TypeError, ValueError):
            port = 23

        return cls(
            name=name,
            commands=commands,
            port=port,
            use_enable=bool(data.get("use_enable", True)),
            enable_command=str(data.get("enable_command", "EN") or ""),
            verify_startup=bool(data.get("verify_startup", False)),
            verify_command=str(data.get("verify_command", "") or ""),
            skip_if_already_upgraded=bool(data.get("skip_if_already_upgraded", False)),
            run_save_command=bool(data.get("run_save_command", True)),
            save_command=str(data.get("save_command", "write") or ""),
            require_strict_success=bool(data.get("require_strict_success", False)),
            success_pattern=str(data.get("success_pattern", "") or ""),
            builtin=bool(data.get("builtin", False)),
        )


def default_vendor_profiles() -> List[VendorProfile]:
    return [
        VendorProfile(
            name=DEFAULT_VENDOR_NAME,
            commands=list(DEFAULT_COMMANDS),
            port=23,
            use_enable=True,
            enable_command="EN",
            verify_startup=True,
            verify_command="",
            skip_if_already_upgraded=True,
            run_save_command=True,
            save_command="write",
            require_strict_success=True,
            success_pattern="",
            builtin=True,
        ),
        VendorProfile(
            name="Cisco IOS / IOS-XE",
            commands=["# Example: copy ftp://user:pass@192.168.1.100/image.bin flash:"],
            port=23,
            use_enable=True,
            enable_command="enable",
            verify_startup=True,
            verify_command="show version",
            skip_if_already_upgraded=False,
            run_save_command=True,
            save_command="write memory",
            require_strict_success=False,
            success_pattern="",
            builtin=False,
        ),
        VendorProfile(
            name="Huawei VRP",
            commands=["# Example: ftp 192.168.1.100"],
            port=23,
            use_enable=False,
            enable_command="super",
            verify_startup=True,
            verify_command="display version",
            skip_if_already_upgraded=False,
            run_save_command=True,
            save_command="save",
            require_strict_success=False,
            success_pattern="",
            builtin=False,
        ),
        VendorProfile(
            name="Juniper Junos",
            commands=["# Example: request system software add ftp://user:pass@192.168.1.100/junos.tgz"],
            port=23,
            use_enable=False,
            enable_command="",
            verify_startup=True,
            verify_command="show version",
            skip_if_already_upgraded=False,
            run_save_command=False,
            save_command="",
            require_strict_success=False,
            success_pattern="",
            builtin=False,
        ),
        VendorProfile(
            name="Nokia SR OS",
            commands=["# Example: file copy ftp://user:pass@192.168.1.100/both.tim cf3:\\"],
            port=23,
            use_enable=False,
            enable_command="",
            verify_startup=True,
            verify_command="show version",
            skip_if_already_upgraded=False,
            run_save_command=True,
            save_command="admin save",
            require_strict_success=False,
            success_pattern="",
            builtin=False,
        ),
        VendorProfile(
            name="MikroTik RouterOS",
            commands=["# Example: /tool fetch url=http://192.168.1.100/routeros.npk"],
            port=23,
            use_enable=False,
            enable_command="",
            verify_startup=True,
            verify_command="/system resource print",
            skip_if_already_upgraded=False,
            run_save_command=False,
            save_command="",
            require_strict_success=False,
            success_pattern="",
            builtin=False,
        ),
    ]


@dataclass
class UpgradeConfig:
    routers: List[str]
    login_id: str = ""
    login_password: str = ""
    enable_password: str = ""
    commands: List[str] = field(default_factory=lambda: list(DEFAULT_COMMANDS))
    port: int = 23
    enable_command: str = "EN"
    verify_startup: bool = True
    run_save_command: bool = True
    save_command: str = "write"
    connect_timeout: float = 10.0
    command_timeout: float = 30.0
    download_idle_timeout: float = 180.0
    download_max_timeout: float = 900.0
    max_workers: int = 5
    skip_if_already_upgraded: bool = True
    stagger_delay: float = 2.0
    download_retries: int = 1
    mode: ExecutionMode = ExecutionMode.DRY_RUN
    output_dir: str = ""
    vendor_name: str = DEFAULT_VENDOR_NAME
    use_enable: bool = True
    verify_command: str = ""
    require_strict_success: bool = True
    success_pattern: str = ""

    def secrets(self) -> List[str]:
        return [s for s in (self.login_password, self.enable_password) if s]


@dataclass
class RouterResult:
    ip: str
    hostname: str = ""
    status: RouterStatus = RouterStatus.PENDING
    current_step: str = "Queued"
    slot_results: Dict[int, SlotStartupInfo] = field(default_factory=dict)
    downloads_completed: int = 0
    downloads_skipped: int = 0
    downloads_total: int = 0
    duration_seconds: float = 0.0
    config_saved: str = "No"
    error_message: str = ""
    started_at: str = ""
    finished_at: str = ""
    log_file: str = ""
    transcript: List[str] = field(default_factory=list)
    raw_cli_output: List[str] = field(default_factory=list)
    vendor_name: str = DEFAULT_VENDOR_NAME
    verify_output: str = ""


def parse_ip_list(raw_text: str) -> Tuple[List[str], List[str]]:
    """
    Parse router IPv4 addresses separated by newlines, commas, semicolons, or whitespace.
    Full-line comments starting with '#' and blank entries are ignored.
    Preserves insertion order and deduplicates valid IPs.
    """
    valid: List[str] = []
    invalid: List[str] = []
    seen = set()

    for line in raw_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for token in re.split(r"[,;\s]+", stripped):
            item = token.strip()
            if not item:
                continue
            try:
                ip = str(ipaddress.IPv4Address(item))
            except ipaddress.AddressValueError:
                invalid.append(item)
                continue
            if ip not in seen:
                seen.add(ip)
                valid.append(ip)

    return valid, invalid


def parse_commands(raw_text: str) -> List[str]:
    """Parse newline-separated CLI commands, ignoring blank and '#' comment lines."""
    commands: List[str] = []
    for line in raw_text.splitlines():
        cmd = line.strip()
        if not cmd or cmd.startswith("#"):
            continue
        commands.append(cmd)
    return commands


def has_dangerous_reboot_command(commands: List[str]) -> Optional[str]:
    """Return the first command that runs reboot/reload/reset (standalone or chained), or None."""
    for cmd in commands:
        if cmd and DANGEROUS_COMMAND_RE.search(cmd):
            return cmd
    return None

"""Settings persistence (excluding passwords) and log / Excel report export."""

from __future__ import annotations

import csv
import json
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from models import (
    DEFAULT_COMMANDS,
    DEFAULT_VENDOR_NAME,
    RouterResult,
    VendorProfile,
    default_vendor_profiles,
)

try:
    import openpyxl
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    OPENPYXL_AVAILABLE = True
except ImportError:
    OPENPYXL_AVAILABLE = False


FORBIDDEN_SECRET_KEYS = {
    "password",
    "login_password",
    "enable_password",
    "passwd",
    "secret",
}

ALLOWED_SETTING_KEYS = {
    "login_id",
    "routers_text",
    "commands_text",
    "port",
    "use_enable",
    "enable_command",
    "save_command",
    "verify_startup",
    "verify_command",
    "run_save_command",
    "auto_export",
    "max_workers",
    "skip_if_already_upgraded",
    "stagger_delay",
    "download_retries",
    "connect_timeout",
    "download_idle_timeout",
    "download_max_timeout",
    "output_dir",
    "selected_vendor",
    "vendor_profiles",
}


def _strip_forbidden_secrets(obj: Any) -> Any:
    """Recursively strip any forbidden password/secret keys from dicts/lists."""
    if isinstance(obj, dict):
        return {
            k: _strip_forbidden_secrets(v)
            for k, v in obj.items()
            if str(k).lower() not in FORBIDDEN_SECRET_KEYS
        }
    if isinstance(obj, list):
        return [_strip_forbidden_secrets(item) for item in obj]
    return obj


def _sanitize_vendor_profiles(raw_profiles: Any) -> List[Dict[str, Any]]:
    """Validate vendor profile dicts, strip secrets, dedupe by name, and ensure Default (LER) exists."""
    cleaned: List[VendorProfile] = []
    seen: set = set()
    if isinstance(raw_profiles, list):
        for entry in raw_profiles:
            if not isinstance(entry, dict):
                continue
            safe_entry = _strip_forbidden_secrets(entry)
            profile = VendorProfile.from_dict(safe_entry)
            if profile is None:
                continue
            key = profile.name.lower()
            if key in seen:
                continue
            if key == DEFAULT_VENDOR_NAME.lower():
                profile.name = DEFAULT_VENDOR_NAME
                profile.builtin = True
                profile.require_strict_success = True
            seen.add(key)
            cleaned.append(profile)

    if DEFAULT_VENDOR_NAME.lower() not in seen:
        default_ler = default_vendor_profiles()[0]
        cleaned.insert(0, default_ler)
    else:
        for idx, prof in enumerate(cleaned):
            if prof.name.lower() == DEFAULT_VENDOR_NAME.lower() and idx > 0:
                cleaned.insert(0, cleaned.pop(idx))
                break

    return [p.to_dict() for p in cleaned]


def default_settings(base_dir: Path) -> Dict[str, Any]:
    return {
        "login_id": "",
        "routers_text": "",
        "commands_text": "\n".join(DEFAULT_COMMANDS),
        "port": 23,
        "use_enable": True,
        "enable_command": "EN",
        "save_command": "write",
        "verify_startup": True,
        "verify_command": "",
        "run_save_command": True,
        "auto_export": True,
        "max_workers": 5,
        "skip_if_already_upgraded": True,
        "stagger_delay": 2.0,
        "download_retries": 1,
        "connect_timeout": 10.0,
        "download_idle_timeout": 180.0,
        "download_max_timeout": 900.0,
        "output_dir": str(base_dir / "reports"),
        "selected_vendor": DEFAULT_VENDOR_NAME,
        "vendor_profiles": [p.to_dict() for p in default_vendor_profiles()],
    }


def _nearest_existing_dir(path: Path) -> Optional[Path]:
    current = path
    while True:
        if current.exists():
            return current if current.is_dir() else current.parent
        parent = current.parent
        if parent == current:
            return None
        current = parent


def _resolve_portable_output_dir(raw_output_dir: Any, base_dir: Path) -> str:
    """Resolve output_dir relative to base_dir and fall back if target is inaccessible."""
    default_dir = base_dir / "reports"
    if not isinstance(raw_output_dir, str) or not raw_output_dir.strip():
        return str(default_dir)
    raw_path = Path(raw_output_dir.strip())
    candidate = raw_path if raw_path.is_absolute() else (base_dir / raw_path)
    ancestor = _nearest_existing_dir(candidate)
    if ancestor is None:
        return str(default_dir)
    try:
        with tempfile.TemporaryFile(dir=str(ancestor)):
            pass
    except OSError:
        return str(default_dir)
    return str(candidate)


def _sanitize_cell(value: str) -> str:
    """Neutralize spreadsheet formula-injection prefixes in untrusted text fields."""
    if value and value[0] in ("=", "+", "@", "\t", "\r"):
        return "'" + value
    return value


class SettingsStore:
    """Loads and saves non-secret frontend settings as JSON."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def load(self) -> Dict[str, Any]:
        defaults = default_settings(self.path.parent)
        if not self.path.exists():
            return defaults
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return defaults
        if not isinstance(raw, dict):
            return defaults
        for key in ALLOWED_SETTING_KEYS:
            if key in raw:
                defaults[key] = raw[key]
        if "vendor_profiles" in raw:
            defaults["vendor_profiles"] = _sanitize_vendor_profiles(raw["vendor_profiles"])
        valid_names = {p["name"] for p in defaults["vendor_profiles"]}
        if defaults.get("selected_vendor") not in valid_names:
            defaults["selected_vendor"] = DEFAULT_VENDOR_NAME
        defaults["output_dir"] = _resolve_portable_output_dir(
            defaults.get("output_dir", ""), self.path.parent
        )
        return defaults

    def save(self, data: Dict[str, Any]) -> None:
        sanitized: Dict[str, Any] = {}
        for key, value in data.items():
            if key.lower() in FORBIDDEN_SECRET_KEYS:
                continue
            if key in ALLOWED_SETTING_KEYS:
                sanitized[key] = _strip_forbidden_secrets(value)
        if "vendor_profiles" in sanitized:
            sanitized["vendor_profiles"] = _sanitize_vendor_profiles(sanitized["vendor_profiles"])
        if "output_dir" in sanitized:
            raw_out = str(sanitized["output_dir"]).strip()
            default_dir = self.path.parent / "reports"
            if not raw_out:
                sanitized["output_dir"] = ""
            else:
                try:
                    if Path(raw_out).resolve() == default_dir.resolve():
                        sanitized["output_dir"] = ""
                except OSError:
                    sanitized["output_dir"] = ""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(sanitized, indent=2), encoding="utf-8")


class ReportExporter:
    """Writes per-router redacted .log files and styled .xlsx (or CSV fallback) summaries."""

    @staticmethod
    def create_run_dir(base_output_dir: Path, mode_label: str) -> Path:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        base_name = f"upgrade_{mode_label.lower()}_{stamp}"
        base_path = Path(base_output_dir)
        run_dir = base_path / base_name
        counter = 1
        while run_dir.exists():
            run_dir = base_path / f"{base_name}_{counter}"
            counter += 1
        run_dir.mkdir(parents=True, exist_ok=True)
        return run_dir

    @staticmethod
    def save_router_log(run_dir: Path, result: RouterResult) -> Path:
        run_dir = Path(run_dir)
        run_dir.mkdir(parents=True, exist_ok=True)
        safe_ip = result.ip.replace(":", "_").replace("/", "_")
        log_path = run_dir / f"{safe_ip}.log"
        header = [
            "=" * 72,
            f"Router IP     : {result.ip}",
            f"Hostname      : {result.hostname or 'N/A'}",
            f"Vendor        : {result.vendor_name or DEFAULT_VENDOR_NAME}",
            f"Status        : {result.status.value}",
            f"Downloads     : {result.downloads_completed}/{result.downloads_total} (Skipped: {result.downloads_skipped})",
            f"Duration (s)  : {result.duration_seconds:.1f}",
            f"Config Saved  : {result.config_saved}",
            f"Started At    : {result.started_at}",
            f"Finished At   : {result.finished_at}",
            f"Error         : {result.error_message or 'None'}",
            "=" * 72,
            "",
        ]
        body = "\n".join(result.transcript)
        raw_cli = "".join(result.raw_cli_output).strip()
        extra = ""
        if raw_cli:
            extra = (
                "\n\n"
                + "=" * 72
                + "\nRAW ROUTER CLI TRANSCRIPT (passwords redacted)\n"
                + "=" * 72
                + "\n"
                + raw_cli
                + "\n"
            )
        log_path.write_text("\n".join(header) + body + "\n" + extra, encoding="utf-8")
        return log_path

    @staticmethod
    def export_report(results: List[RouterResult], filepath: Path) -> Path:
        filepath = Path(filepath)
        filepath.parent.mkdir(parents=True, exist_ok=True)

        slot_ids = sorted({slot for res in results for slot in res.slot_results.keys()})
        if not slot_ids:
            slot_ids = [7, 8]

        headers = ["IP Address", "Hostname", "Status", "Downloads", "Skipped", "Duration (s)", "Config Saved"]
        for slot in slot_ids:
            headers.append(f"Slot {slot} Current")
            headers.append(f"Slot {slot} Next-Startup")
        headers.extend(["Started At", "Finished At", "Error", "Log File", "Vendor"])

        rows: List[List[str]] = []
        for res in results:
            row = [
                res.ip,
                _sanitize_cell(res.hostname),
                res.status.value,
                f"{res.downloads_completed}/{res.downloads_total}",
                str(res.downloads_skipped),
                f"{res.duration_seconds:.1f}",
                res.config_saved,
            ]
            for slot in slot_ids:
                info = res.slot_results.get(slot)
                row.append(info.current_version if info else "")
                row.append(info.nextstartup_version if info else "")
            row.extend([
                res.started_at,
                res.finished_at,
                _sanitize_cell(res.error_message),
                res.log_file,
                _sanitize_cell(res.vendor_name or DEFAULT_VENDOR_NAME),
            ])
            rows.append(row)

        if filepath.suffix.lower() == ".csv" or not OPENPYXL_AVAILABLE:
            csv_path = filepath if filepath.suffix.lower() == ".csv" else filepath.with_suffix(".csv")
            with csv_path.open("w", newline="", encoding="utf-8") as fh:
                writer = csv.writer(fh)
                writer.writerow(headers)
                writer.writerows(rows)
            return csv_path

        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Upgrade Report"

        header_fill = PatternFill(start_color="1F4E78", end_color="1F4E78", fill_type="solid")
        header_font = Font(color="FFFFFF", bold=True, size=11)
        ws.append(headers)
        for col_idx in range(1, len(headers) + 1):
            cell = ws.cell(row=1, column=col_idx)
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = Alignment(horizontal="center", vertical="center")

        status_fills = {
            "SUCCESS": PatternFill(start_color="C6EFCE", end_color="C6EFCE", fill_type="solid"),
            "DRY-RUN OK": PatternFill(start_color="D9E1F2", end_color="D9E1F2", fill_type="solid"),
            "REACHABLE": PatternFill(start_color="C6EFCE", end_color="C6EFCE", fill_type="solid"),
            "FAILED": PatternFill(start_color="FFC7CE", end_color="FFC7CE", fill_type="solid"),
            "UNREACHABLE": PatternFill(start_color="FFC7CE", end_color="FFC7CE", fill_type="solid"),
            "STOPPED": PatternFill(start_color="FFEB9C", end_color="FFEB9C", fill_type="solid"),
        }

        for row_idx, row in enumerate(rows, start=2):
            ws.append(row)
            status_val = row[2]
            fill = status_fills.get(status_val)
            if fill:
                ws.cell(row=row_idx, column=3).fill = fill

        ws.freeze_panes = "A2"
        ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{max(1, len(rows) + 1)}"

        for col_idx, col_name in enumerate(headers, start=1):
            max_len = len(col_name)
            for row in rows:
                val_len = len(str(row[col_idx - 1]))
                if val_len > max_len:
                    max_len = val_len
            ws.column_dimensions[get_column_letter(col_idx)].width = min(max_len + 4, 48)

        wb.save(filepath)
        return filepath

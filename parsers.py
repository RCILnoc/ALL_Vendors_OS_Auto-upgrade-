"""Prompt detection, download outcome analysis, startup verification parser, and secret redaction."""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

from models import SlotStartupInfo

USERNAME_PROMPT_RE = re.compile(
    r"(?:user[ \t]*name|user|login(?:[ \t]+as)?|account)[ \t]*:[ \t]*\Z",
    re.IGNORECASE,
)
PASSWORD_PROMPT_RE = re.compile(r"(?:password|passwd|passcode)[ \t]*:[ \t]*\Z", re.IGNORECASE)
EXEC_PROMPT_RE = re.compile(r"^[ \t]*\*?([A-Za-z0-9][A-Za-z0-9_.\-/:@~()]{0,63})([>#\$])[ \t]*\Z")
MIKROTIK_PROMPT_RE = re.compile(
    r"^[ \t]*\[([A-Za-z0-9_.\-]+@[A-Za-z0-9_.\-]+)\](?:[ \t]+/[A-Za-z0-9_.\-/]*)?[ \t]*(>)[ \t]*\Z"
)
HUAWEI_USER_PROMPT_RE = re.compile(r"^[ \t]*<([A-Za-z0-9][A-Za-z0-9_.\-]{1,63})>[ \t]*\Z")
HUAWEI_SYS_PROMPT_RE = re.compile(r"^[ \t]*\[[~*]?([A-Za-z0-9][A-Za-z0-9_.\-/]{1,63})\][ \t]*\Z")
ANY_PRIV_PROMPT_RE = re.compile(r"^[ \t]*\*?[A-Za-z0-9][A-Za-z0-9_.\-/:@~()]{0,63}#[ \t]*\Z")
NON_PROMPT_BRACKET_WORDS = {
    "ok",
    "more",
    "confirm",
    "yes",
    "no",
    "y/n",
    "yes/no",
    "y/n/q",
    "done",
    "fail",
    "failed",
    "error",
    "pass",
    "passed",
    "warning",
    "info",
    "abort",
    "aborted",
}
NUMERIC_BRACKET_RE = re.compile(r"^[\d./%\-\s]+$")

CONFIRM_PROMPT_RE = re.compile(
    r"(?:\[y/n\]|\(y/n\)|\[yes/no\]|\(yes/no\)|are you sure[^\n]*|confirm[^\n]*|overwrite[^\n]*|save[^\n]*\?)[ \t]*:?[ \t]*\Z",
    re.IGNORECASE,
)
REBOOT_CONFIRM_RE = re.compile(
    r"(?:reboot|reload|restart|reset)[^\n]*(?:\[y/n\]|\(y/n\)|\[yes/no\]|\(yes/no\)|\[confirm\]|\?)[ \t]*:?[ \t]*\Z",
    re.IGNORECASE,
)
YES_NO_FULL_PROMPT_RE = re.compile(r"(?:\[yes/no\]|\(yes/no\))[ \t]*:?\??[ \t]*\Z", re.IGNORECASE)
CONFIRM_YN_PROMPT_RE = re.compile(r"(?:\[y/n\]|\(y/n\)|\[y/n/[a-z]\])[ \t]*:?\??[ \t]*\Z", re.IGNORECASE)
DEFAULT_CONFIRM_PROMPT_RE = re.compile(
    r"(?:\[confirm\]|\[[^\]\n]{1,80}\][\?:][ \t]*|press\s+(?:enter|return)[^\n]*)[ \t]*\Z",
    re.IGNORECASE,
)
PAGINATION_RE = re.compile(
    r"(?:-{2,}\s*\(?more(?:\s+\d+%)?\)?\s*-{2,}(?:\s*or\s*\(q\)uit)?|\[more\]|press any key to continue[^\n]*|more:\s*<space>)",
    re.IGNORECASE,
)
PRESS_ENTER_BANNER_RE = re.compile(
    r"press\s+(?:return|enter)(?:\s+to\s+[^\n]*)?[ \t]*\Z",
    re.IGNORECASE,
)

AUTH_ERROR_RE = re.compile(
    r"(authentication\s+fail(?:ed|ure)|login\s+incorrect|invalid\s+(?:user(?:name)?|password)|"
    r"bad\s+password|%\s*bad\s+secrets|%\s*access\s+denied|access\s+denied|authorization\s+failed)",
    re.IGNORECASE,
)

CLI_ERROR_RE = re.compile(
    r"(invalid\s+(?:input|command|parameter|syntax)|unknown\s+command|unrecognized\s+command|"
    r"%\s*incomplete\s+command|%\s*ambiguous\s+command|%\s*invalid\s+input|"
    r"command\s+not\s+found|failed\s+to\s+save|could\s+not\s+save|error\s+saving)",
    re.IGNORECASE,
)

DOWNLOAD_SUCCESS_RE = re.compile(
    r"(set\s+successfully|download\s+system\s+success|download\s+.*success|write\s+.*success)",
    re.IGNORECASE,
)

DOWNLOAD_FAILURE_RE = re.compile(
    r"(download\s+system\s+fail|ftp\s+.*fail|can(?:'t|not)\s+(?:connect|open|find|login|get|write)|"
    r"no\s+such\s+file|not\s+enough\s+(?:space|memory)|checksum\s+.*(?:fail|error)|"
    r"timed?\s*out|permission\s+denied|login\s+failed|%\s*(?:error|invalid|incomplete|unknown)|"
    r"\berror\s*:|\bfailed\b)",
    re.IGNORECASE,
)

BENIGN_DOWNLOAD_WARNING_RE = re.compile(
    r"warning\s*:\s*download\s+system\s+success",
    re.IGNORECASE,
)

BENIGN_OUTPUT_LINE_RE = re.compile(
    r"(?:warning\s*:\s*download\s+system\s+success|"
    r"\b(?:0|no|zero)\s+(?:errors?|failures?|failed)\b|"
    r"without\s+errors?|(?:errors?|failures?|failed)\s*[:=]\s*0\b)",
    re.IGNORECASE,
)

GENERIC_FAILURE_RE = re.compile(
    r"(?:invalid\s+(?:input|command|parameter|syntax)|unknown\s+command|unrecognized\s+command(?:\s+found)?|"
    r"%\s*incomplete\s+command|%\s*ambiguous\s+command|%\s*invalid\s+input|command\s+not\s+found|bad\s+command|"
    r"failed\s+to\s+save|could\s+not\s+save|error\s+saving|syntax\s+error|"
    r"download\s+system\s+fail|ftp\s+.*fail|tftp\s+.*fail|scp\s+.*fail|"
    r"copy\s+fail|transfer\s+fail|file\s+not\s+found|connection\s+refused|host\s+unreachable|no\s+route\s+to\s+host|"
    r"can(?:'t|not)\s+(?:connect|open|find|login|get|write)|no\s+such\s+file|"
    r"(?:not\s+enough|insufficient)\s+(?:space|memory)|no\s+space\s+left(?:\s+on\s+device)?|"
    r"(?:invalid|corrupt(?:ed)?|incompatible)\s+(?:image|firmware|package|file)|"
    r"(?:checksum|md5)\s+.*(?:fail|error)|"
    r"timed?\s*out|permission\s+denied|access\s+(?:is\s+)?denied|authorization\s+failed|login\s+failed|"
    r"\b(?:404\s+not\s+found|403\s+forbidden|530\s+login\s+incorrect|550\s+(?:failed|no\s+such|permission|file))\b|"
    r"%\s*(?:error|invalid|incomplete|unknown)|"
    r"\berror\s*:|\bfailed\b|\baborted\b)",
    re.IGNORECASE,
)

GENERIC_SUCCESS_RE = re.compile(
    r"(?:set\s+successfully|download\s+.*success|write\s+.*success|bytes?\s+copied|"
    r"copy\s+complete|transfer\s+complete|upgraded?\s+successfully|completed?\s+successfully|"
    r"verified\s+ok|\[ok\])",
    re.IGNORECASE,
)

SLOT_CMD_RE = re.compile(r"\bslot\s+(\d+)\b", re.IGNORECASE)
TARGET_VERSION_RE = re.compile(
    r"(\d+\.\d+\.\d+(?:[_-]\w+)?)(?:\.system)?\.bin\b",
    re.IGNORECASE,
)
SLOT_ID_RE = re.compile(r"^\s*SlotId\s*:\s*(\d+)\s*$", re.IGNORECASE | re.MULTILINE)
SYSTEM_LINE_RE = re.compile(
    r"^\s*system\d+\s*:\s*(\S+)\s+\d+(?:[ \t]+([^\r\n]+))?\s*$",
    re.IGNORECASE | re.MULTILINE,
)
BOOTROM_LINE_RE = re.compile(r"^\s*bootrom\s*:\s*(\S+)\s*$", re.IGNORECASE | re.MULTILINE)


def _extract_line(text: str, pos: int) -> str:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    if end == -1:
        end = len(text)
    return text[start:end].strip()


def extract_prompt(text: str) -> Optional[Tuple[str, str]]:
    """Return (hostname, mode_char) if the trailing line is a standalone router CLI prompt."""
    if not text:
        return None
    tail = text.rsplit("\n", 1)[-1]
    if not tail.strip():
        return None

    mk = MIKROTIK_PROMPT_RE.match(tail)
    if mk:
        return mk.group(1), mk.group(2)

    hw_user = HUAWEI_USER_PROMPT_RE.match(tail)
    if hw_user:
        return hw_user.group(1), ">"

    hw_sys = HUAWEI_SYS_PROMPT_RE.match(tail)
    if hw_sys:
        token = hw_sys.group(1)
        if token.lower() not in NON_PROMPT_BRACKET_WORDS and not NUMERIC_BRACKET_RE.fullmatch(token):
            return token, "]"

    match = EXEC_PROMPT_RE.match(tail)
    if match:
        return match.group(1), match.group(2)
    return None


def matches_priv_prompt(text: str, hostname: Optional[str] = None) -> bool:
    """
    Return True ONLY if the trailing line after the last newline is a standalone
    privileged prompt (e.g. 'CYI-LER-112#'). Rejects inline '#' like 'upg4Ftp#'.
    """
    if not text:
        return False
    tail = text.rsplit("\n", 1)[-1]
    if hostname:
        pattern = re.compile(rf"^[ \t]*\*?{re.escape(hostname)}#[ \t]*\Z")
        return bool(pattern.match(tail))
    return bool(ANY_PRIV_PROMPT_RE.match(tail))


def matches_cli_prompt(text: str, hostname: Optional[str] = None, allowed_chars: str = "#>$]") -> bool:
    """Return True if the trailing line is a standalone CLI prompt matching hostname & allowed mode chars."""
    if not text or not allowed_chars:
        return False
    tail = text.rsplit("\n", 1)[-1]
    if not tail.strip():
        return False

    if hostname:
        esc = re.escape(hostname)
        char_class = re.escape(allowed_chars)
        if re.match(rf"^[ \t]*\*?{esc}(?:\([^)\n]{{1,32}}\))?[{char_class}][ \t]*\Z", tail):
            return True
        if "@" in hostname and ":" in hostname:
            user_host = hostname.rsplit(":", 1)[0]
            if re.match(rf"^[ \t]*{re.escape(user_host)}:[^\s#>$]{{0,120}}[{char_class}][ \t]*\Z", tail):
                return True
        if ">" in allowed_chars:
            if re.match(rf"^[ \t]*<{esc}>[ \t]*\Z", tail):
                return True
            if re.match(rf"^[ \t]*\[{esc}\](?:[ \t]+/[A-Za-z0-9_.\-/]*)?[ \t]*>[ \t]*\Z", tail):
                return True
        if "]" in allowed_chars:
            if re.match(rf"^[ \t]*\[[~*]?{esc}(?:-[^\]]{{1,32}})?\][ \t]*\Z", tail):
                return True
        return False

    parsed = extract_prompt(tail)
    return parsed is not None and parsed[1] in allowed_chars


def detect_interactive_prompt(text: str) -> Optional[Tuple[str, str]]:
    """
    Detect interactive CLI prompts during upgrade/save commands and return (reply, description).
    Safety-first: reboot/reload/restart/reset prompts ALWAYS decline with 'n' or 'no'.
    """
    if not text:
        return None
    tail = text.rsplit("\n", 1)[-1]
    if not tail.strip():
        return None

    if REBOOT_CONFIRM_RE.search(tail):
        if YES_NO_FULL_PROMPT_RE.search(tail):
            return "no", "reboot/reload prompt (declined)"
        return "n", "reboot/reload prompt (declined)"

    if YES_NO_FULL_PROMPT_RE.search(tail):
        return "yes", "yes/no confirmation"
    if CONFIRM_YN_PROMPT_RE.search(tail):
        return "y", "y/n confirmation"
    if DEFAULT_CONFIRM_PROMPT_RE.search(tail):
        return "", "default/confirm prompt (Enter)"
    if CONFIRM_PROMPT_RE.search(tail):
        return "y", "confirmation prompt"
    return None


def detect_auth_error(text: str) -> Optional[str]:
    match = AUTH_ERROR_RE.search(text)
    if not match:
        return None
    return _extract_line(text, match.start())


def detect_cli_error(text: str) -> Optional[str]:
    match = CLI_ERROR_RE.search(text)
    if not match:
        return None
    return _extract_line(text, match.start())


def evaluate_download_output(output: str) -> Tuple[bool, str]:
    """
    Inspect FTP download output for success vs. failure.
    Ignores the benign WARNING:download system success line.
    """
    if not output:
        return False, "No output received from download command."

    lines = output.splitlines()
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        if BENIGN_DOWNLOAD_WARNING_RE.search(stripped):
            continue
        if DOWNLOAD_FAILURE_RE.search(stripped):
            return False, stripped

    if DOWNLOAD_SUCCESS_RE.search(output):
        return True, "Download succeeded"

    return False, "Download did not report 'Set successfully' or 'download system success'."


def evaluate_command_output(
    output: str,
    strict_ler: bool = True,
    success_pattern: str = "",
) -> Tuple[bool, str]:
    """
    Evaluate OS upgrade command output for either strict LER mode or flexible multi-vendor mode.
    """
    pattern_clean = (success_pattern or "").strip()
    if strict_ler and not pattern_clean:
        return evaluate_download_output(output)

    for line in (output or "").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if BENIGN_OUTPUT_LINE_RE.search(stripped):
            continue
        if GENERIC_FAILURE_RE.search(stripped):
            return False, stripped

    if pattern_clean:
        try:
            matched = bool(re.search(pattern_clean, output or "", re.IGNORECASE))
        except re.error:
            matched = pattern_clean.lower() in (output or "").lower()
        if not matched:
            return False, f"Output did not match expected success pattern: {pattern_clean}"
        return True, "Matched expected success pattern"

    if GENERIC_SUCCESS_RE.search(output or ""):
        return True, "Command succeeded"
    return True, "Command completed cleanly"


def extract_slot_numbers(commands: List[str]) -> List[int]:
    """Extract unique sorted slot numbers referenced via 'slot <N>' in commands."""
    slots = {int(match.group(1)) for cmd in commands for match in SLOT_CMD_RE.finditer(cmd)}
    return sorted(slots)


def extract_command_slot(command: str) -> Optional[int]:
    """Extract the slot number referenced in a single CLI command, or None."""
    match = SLOT_CMD_RE.search(command)
    return int(match.group(1)) if match else None


def extract_target_version(command: str) -> Optional[str]:
    """Extract target OS version token from an image filename (e.g. '10.4.83' from '10.4.83.system.bin')."""
    match = TARGET_VERSION_RE.search(command)
    if not match:
        return None
    return match.group(1)


def slot_has_version(info: SlotStartupInfo, target_version: str) -> Optional[str]:
    """Return 'current' or 'nextstartup' if the slot already holds target_version, else None."""
    if not target_version:
        return None
    needle = target_version.lower()
    if info.current_version and needle in info.current_version.lower():
        return "current"
    if info.nextstartup_version and needle in info.nextstartup_version.lower():
        return "nextstartup"
    return None


def parse_startup_output(output: str, expected_slot: Optional[int] = None) -> SlotStartupInfo:
    """Parse 'sh startup slot X' output into a SlotStartupInfo dataclass."""
    slot_match = SLOT_ID_RE.search(output)
    slot_id = int(slot_match.group(1)) if slot_match else (expected_slot or 0)

    current_version = ""
    nextstartup_version = ""
    for version, comments in SYSTEM_LINE_RE.findall(output):
        comment_lower = (comments or "").lower()
        if "current" in comment_lower:
            current_version = version
        if "nextstartup" in comment_lower or "next-startup" in comment_lower:
            nextstartup_version = version

    bootrom_match = BOOTROM_LINE_RE.search(output)
    bootrom_version = bootrom_match.group(1) if bootrom_match else ""

    return SlotStartupInfo(
        slot_id=slot_id,
        current_version=current_version,
        nextstartup_version=nextstartup_version,
        bootrom_version=bootrom_version,
        raw_output=output,
    )


def redact_secrets(text: str, secrets: List[str]) -> str:
    """Replace any non-empty secret string with '******'."""
    result = text
    for secret in sorted({s for s in secrets if s}, key=len, reverse=True):
        result = result.replace(secret, "******")
    return result

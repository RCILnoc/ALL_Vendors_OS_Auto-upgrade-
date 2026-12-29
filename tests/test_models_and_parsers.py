"""Unit tests for models.py and parsers.py."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from models import (
    DEFAULT_COMMANDS,
    DEFAULT_VENDOR_NAME,
    SlotStartupInfo,
    VendorProfile,
    default_vendor_profiles,
    has_dangerous_reboot_command,
    parse_commands,
    parse_ip_list,
)
from parsers import (
    PAGINATION_RE,
    USERNAME_PROMPT_RE,
    detect_auth_error,
    detect_interactive_prompt,
    evaluate_command_output,
    evaluate_download_output,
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


def test_parse_ip_list_formats_comments_dedupe_and_invalid():
    raw = """
    # Core LER routers
    192.168.10.1, 192.168.10.2; 192.168.10.3
    192.168.10.1   999.1.1.1
    not-an-ip
    """
    valid, invalid = parse_ip_list(raw)
    assert valid == ["192.168.10.1", "192.168.10.2", "192.168.10.3"]
    assert invalid == ["999.1.1.1", "not-an-ip"]


def test_parse_commands_and_dangerous_reboot_detection():
    raw = "\n# Slot 8 first\n  download system ftp 192.168.1.100 upgrade upg4Ftp# slot 8 10.4.83.system.bin  \n\n"
    cmds = parse_commands(raw)
    assert cmds == [DEFAULT_COMMANDS[0]]
    assert has_dangerous_reboot_command(DEFAULT_COMMANDS) is None
    assert has_dangerous_reboot_command(["reboot slot 8"]) == "reboot slot 8"
    assert has_dangerous_reboot_command(["RELOAD"]) == "RELOAD"
    assert has_dangerous_reboot_command(["reset system"]) == "reset system"
    assert has_dangerous_reboot_command(["download system ftp 1.1.1.1 u p slot 8 a.bin; reboot"]) is not None
    assert has_dangerous_reboot_command(["write && reload"]) is not None
    assert has_dangerous_reboot_command(["sh version | reset"]) is not None


def test_matches_priv_prompt_rejects_inline_hash_and_split_ftp_password():
    full_echo = "CYI-LER-112#download system ftp 192.168.1.100 upgrade upg4Ftp# slot 8 10.4.83.system.bin"
    split_echo = "CYI-LER-112#download system ftp 192.168.1.100 upgrade upg4Ftp#"
    bare_password_fragment = "  upg4Ftp#"
    assert matches_priv_prompt(full_echo, "CYI-LER-112") is False
    assert matches_priv_prompt(split_echo, "CYI-LER-112") is False
    assert matches_priv_prompt(bare_password_fragment, "CYI-LER-112") is False
    assert matches_priv_prompt("Set successfully\nCYI-LER-112#", "CYI-LER-112") is True
    assert matches_priv_prompt("CYI-LER-112#", "CYI-LER-112") is True
    assert matches_priv_prompt("OTHER-RTR#", "CYI-LER-112") is False


def test_extract_prompt_user_and_priv():
    assert extract_prompt("Banner\nCYI-LER-112>") == ("CYI-LER-112", ">")
    assert extract_prompt("CYI-LER-112# ") == ("CYI-LER-112", "#")
    assert extract_prompt("upgrade upg4Ftp#") is None


def test_evaluate_download_output_success_with_benign_warning():
    out = (
        "Waiting...\n"
        "Start ...\n"
        "Getting source file from server ..\n"
        "..........\n"
        "Writing file ..........\n"
        "Set successfully\n\n"
        'WARNING:download system success, "boot [slot X] next-startup" may needed\n'
        "CYI-LER-112#\n"
    )
    ok, msg = evaluate_download_output(out)
    assert ok is True
    assert "succeeded" in msg.lower()


def test_evaluate_download_output_failures():
    for sample in [
        "FTP error: Login failed\nCYI-LER-112#",
        "Error: no such file on server\nCYI-LER-112#",
        "Download system failed due to not enough space\nCYI-LER-112#",
        "Waiting...\nCYI-LER-112#",
    ]:
        ok, _ = evaluate_download_output(sample)
        assert ok is False


def test_extract_slot_numbers_and_parse_startup_output():
    assert extract_slot_numbers(DEFAULT_COMMANDS) == [7, 8]
    sample = """
SlotId           : 7
                 version              filelength          comments
  system1        : 10.4.82_20260422   183317535           current
  system2        : 10.4.83_20260610   183365625           nextstartup
  bootrom        : 1.2.4
CYI-LER-112#
"""
    info = parse_startup_output(sample, expected_slot=7)
    assert info.slot_id == 7
    assert info.current_version == "10.4.82_20260422"
    assert info.nextstartup_version == "10.4.83_20260610"
    assert info.bootrom_version == "1.2.4"


def test_detect_auth_error_and_redact_secrets():
    assert detect_auth_error("% Authentication failed") is not None
    assert detect_auth_error("% Bad secrets") is not None
    assert detect_auth_error("Set successfully") is None
    redacted = redact_secrets("Sent LoginPass!1 and EnablePass!2 ok", ["LoginPass!1", "EnablePass!2", ""])
    assert "LoginPass!1" not in redacted
    assert "EnablePass!2" not in redacted
    assert redacted == "Sent ****** and ****** ok"


def test_target_version_slot_match_and_scrolled_echo_prompt():
    assert extract_command_slot(DEFAULT_COMMANDS[0]) == 8
    assert extract_command_slot(DEFAULT_COMMANDS[1]) == 7
    assert extract_target_version(DEFAULT_COMMANDS[0]) == "10.4.83"
    assert extract_target_version("download system ftp 10.0.0.1 u p slot 7 10.4.83_20260610.system.bin") == "10.4.83_20260610"
    assert extract_target_version("sh version") is None

    info = SlotStartupInfo(slot_id=8, current_version="10.4.82_20260422", nextstartup_version="10.4.83_20260610")
    assert slot_has_version(info, "10.4.83") == "nextstartup"
    assert slot_has_version(info, "10.4.82") == "current"
    assert slot_has_version(info, "10.4.99") is None

    scrolled = "CYI-LER-112#$92.168.1.100 upgrade upg4Ftp#"
    assert matches_priv_prompt(scrolled, "CYI-LER-112") is False


def test_startup_comments_variants_and_username_prompt():
    assert USERNAME_PROMPT_RE.search("User name:") is not None
    assert USERNAME_PROMPT_RE.search("Login:") is not None

    combined = """
SlotId : 8
  system1 : 10.4.83_20260610 183365625 current, nextstartup
  system2 : 10.4.82_20260422 183317535
  bootrom : 1.2.4
"""
    info_combined = parse_startup_output(combined, expected_slot=8)
    assert info_combined.current_version == "10.4.83_20260610"
    assert info_combined.nextstartup_version == "10.4.83_20260610"
    assert info_combined.bootrom_version == "1.2.4"

    hyphenated = """
SlotId : 7
  system1 : 10.4.82_20260422 183317535 current
  system2 : 10.4.83_20260610 183365625 next-startup
  bootrom : 1.2.4
"""
    info_hyphen = parse_startup_output(hyphenated, expected_slot=7)
    assert info_hyphen.current_version == "10.4.82_20260422"
    assert info_hyphen.nextstartup_version == "10.4.83_20260610"


def test_vendor_profile_roundtrip_and_defaults():
    defaults = default_vendor_profiles()
    assert defaults[0].name == DEFAULT_VENDOR_NAME
    assert defaults[0].builtin is True
    assert defaults[0].require_strict_success is True
    assert len(defaults) >= 5

    custom = VendorProfile(
        name="Tejas L2",
        commands=["download os ftp 10.1.1.1 img.bin"],
        port=2323,
        use_enable=False,
        enable_command="",
        verify_startup=True,
        verify_command="show version",
        run_save_command=True,
        save_command="save config",
    )
    restored = VendorProfile.from_dict(custom.to_dict())
    assert restored is not None
    assert restored.name == "Tejas L2"
    assert restored.commands == ["download os ftp 10.1.1.1 img.bin"]
    assert restored.port == 2323
    assert restored.use_enable is False
    assert restored.verify_command == "show version"
    assert VendorProfile.from_dict({"name": "   "}) is None


def test_multi_vendor_prompt_extraction_and_false_positive_rejection():
    assert extract_prompt("Router>") == ("Router", ">")
    assert extract_prompt("Router#") == ("Router", "#")
    assert extract_prompt("RP/0/RP0/CPU0:IOSXR#") == ("RP/0/RP0/CPU0:IOSXR", "#")
    assert extract_prompt("<HUAWEI>") == ("HUAWEI", ">")
    assert extract_prompt("[HUAWEI]") == ("HUAWEI", "]")
    assert extract_prompt("[~HUAWEI]") == ("HUAWEI", "]")
    assert extract_prompt("admin@MX480>") == ("admin@MX480", ">")
    assert extract_prompt("A:SR7-01#") == ("A:SR7-01", "#")
    assert extract_prompt("*A:SR7-01#") == ("A:SR7-01", "#")
    assert extract_prompt("[admin@MikroTik] >") == ("admin@MikroTik", ">")
    assert extract_prompt("root@box:~#") == ("root@box:~", "#")
    assert extract_prompt("user@box:~$") == ("user@box:~", "$")

    # False-positive rejections
    for non_prompt in ("[OK]", "[More]", "[confirm]", "[y/n]", "[yes/no]", "[100%]", "upgrade upg4Ftp#"):
        assert extract_prompt(non_prompt) is None, f"Should not match prompt: {non_prompt}"

    assert matches_cli_prompt("<HUAWEI>", "HUAWEI", "#>$]") is True
    assert matches_cli_prompt("[~HUAWEI]", "HUAWEI", "#>$]") is True
    assert matches_cli_prompt("*A:SR7-01#", "A:SR7-01", "#") is True
    assert matches_cli_prompt("[admin@MikroTik] /system>", "admin@MikroTik", "#>$]") is True
    assert matches_cli_prompt("root@box:/tmp#", "root@box:~", "#>$]") is True
    assert matches_cli_prompt("CYI-LER-112#download system ftp 1.1.1.1 u upg4Ftp#", "CYI-LER-112", "#") is False

    # Pagination variants
    assert PAGINATION_RE.search("--More--") is not None
    assert PAGINATION_RE.search("---- More ----") is not None
    assert PAGINATION_RE.search("---(more 45%)---") is not None


def test_detect_interactive_prompt_and_reboot_safety():
    assert detect_interactive_prompt("Overwrite file? [y/n]: ")[0] == "y"
    assert detect_interactive_prompt("Continue? [yes/no]: ")[0] == "yes"
    assert detect_interactive_prompt("Destination filename [c2960.bin]? ")[0] == ""
    assert detect_interactive_prompt("Please input the file name(*.cfg, *.zip)[vrpcfg.zip]:")[0] == ""
    assert detect_interactive_prompt("Proceed? [confirm]")[0] == ""
    # Reboot/reload prompts MUST decline!
    assert detect_interactive_prompt("Reboot now? [y/n]:")[0] == "n"
    assert detect_interactive_prompt("Do you want to reload system? [yes/no]:")[0] == "no"
    assert detect_interactive_prompt("CYI-LER-112#") is None


def test_evaluate_command_output_strict_vs_generic():
    # Strict LER fails without 'Set successfully'
    ok_strict, _ = evaluate_command_output("183365625 bytes copied in 12.4 secs", strict_ler=True)
    assert ok_strict is False

    # Generic multi-vendor passes clean output and benign '0 errors'
    ok_cisco, _ = evaluate_command_output("183365625 bytes copied in 12.4 secs (0 errors)", strict_ler=False)
    assert ok_cisco is True
    ok_quiet, _ = evaluate_command_output("", strict_ler=False)
    assert ok_quiet is True

    # Generic fails on CLI/transfer errors
    for err_sample in (
        "% Invalid input detected",
        "Copy failed: timeout",
        "Error: file not found",
        "No space left on device",
        "No route to host",
        "Invalid image header",
        "404 Not Found",
        "530 Login incorrect",
        "Access is denied",
    ):
        ok_err, _ = evaluate_command_output(err_sample, strict_ler=False)
        assert ok_err is False, f"Expected failure for: {err_sample}"

    ok_benign, _ = evaluate_command_output("Verified 12 blocks, 0 failed, 0 errors", strict_ler=False)
    assert ok_benign is True

    # Optional custom success pattern
    ok_pat, _ = evaluate_command_output("Package installed cleanly", strict_ler=False, success_pattern="installed cleanly")
    assert ok_pat is True
    bad_pat, _ = evaluate_command_output("Done", strict_ler=False, success_pattern="installed cleanly")
    assert bad_pat is False

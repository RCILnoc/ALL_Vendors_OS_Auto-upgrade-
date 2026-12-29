"""
Router OS Auto-Upgrader (Telnet Desktop App)
============================================
Tkinter frontend for batch router OS upgrades over Telnet:
  Login -> Enable -> FTP download commands -> sh startup slot verification
  -> Router config save (write) -> Redacted .log transcripts + Excel report.

No auto-reboot is ever sent. Passwords are never saved to disk.
"""

from __future__ import annotations

import os
import queue
import sys
import threading
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk
from typing import Dict, List, Optional, Tuple

from models import (
    APP_NAME,
    APP_VERSION,
    DEFAULT_COMMANDS,
    DEFAULT_VENDOR_NAME,
    ExecutionMode,
    RouterResult,
    RouterStatus,
    UpgradeConfig,
    VendorProfile,
    default_vendor_profiles,
    has_dangerous_reboot_command,
    parse_commands,
    parse_ip_list,
)
from storage import ReportExporter, SettingsStore
from upgrader import BatchUpgradeRunner, format_duration


def _resource_path(rel_path: str) -> Path:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS) / rel_path
    return Path(__file__).resolve().parent / rel_path


def _is_dir_writable(path: Path) -> bool:
    probe = path / ".write_probe"
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        return True
    except OSError:
        return False


def _app_base_dir() -> Path:
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        if _is_dir_writable(exe_dir):
            return exe_dir
        fallback = Path.home() / "Documents" / "AllVendorOSAutoUpgrader"
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback
    return Path(__file__).resolve().parent


class RouterUpgraderApp:
    """Responsive Tkinter GUI controller for All Vendor OS Auto-Upgrader."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.base_dir = _app_base_dir()
        self.settings_store = SettingsStore(self.base_dir / "settings.json")

        self.root.title(f"{APP_NAME} v{APP_VERSION} — RailTel NOC")
        self.root.geometry("1320x850")
        self.root.minsize(1140, 760)
        self._logo_photo: Optional[tk.PhotoImage] = None
        self._apply_window_icon()

        self._event_queue: queue.Queue = queue.Queue()
        self._stop_event = threading.Event()
        self._worker_thread: Optional[threading.Thread] = None
        self._is_running = False
        self._after_id: Optional[str] = None
        self._shimmer_after_id: Optional[str] = None
        self._shimmer_idx = 0

        self._results: Dict[str, RouterResult] = {}
        self._row_ids: Dict[str, str] = {}
        self._console_history: List[Tuple[str, str, str, str]] = []  # (stamp, ip, level, msg)
        self._max_console_history = 5000
        self._last_run_dir: Optional[Path] = None
        self._batch_start_time: Optional[float] = None
        self._vendor_profiles: List[VendorProfile] = default_vendor_profiles()
        self._mode_radiobuttons: List[ttk.Radiobutton] = []

        self._init_variables()
        self._configure_styles()
        self._build_ui()
        self._load_settings_into_ui()
        self._update_ip_counter()
        self._apply_initial_sashes()

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._after_id = self.root.after(100, self._poll_events)
        self._shimmer_after_id = self.root.after(140, self._animate_author_badge)

    def _apply_initial_sashes(self) -> None:
        def _set() -> None:
            try:
                self.root.update_idletasks()
                if hasattr(self, "_main_pane"):
                    main_h = self._main_pane.winfo_height()
                    top_sash = min(410, max(350, int(main_h * 0.54))) if main_h > 200 else 400
                    self._main_pane.sashpos(0, top_sash)
                if hasattr(self, "_bottom_split"):
                    bot_h = self._bottom_split.winfo_height()
                    bot_sash = max(120, int(bot_h * 0.52)) if bot_h > 180 else 190
                    self._bottom_split.sashpos(0, bot_sash)
            except tk.TclError:
                pass
        self.root.after(50, _set)

    # ------------------------------------------------------------------
    # Setup & styling
    # ------------------------------------------------------------------
    def _init_variables(self) -> None:
        self.mode_var = tk.StringVar(value=ExecutionMode.SIMULATED.value)
        self.selected_vendor_var = tk.StringVar(value=DEFAULT_VENDOR_NAME)
        self.login_id_var = tk.StringVar()
        self.login_password_var = tk.StringVar()
        self.enable_password_var = tk.StringVar()
        self.use_enable_var = tk.BooleanVar(value=True)
        self.show_login_pwd_var = tk.BooleanVar(value=False)
        self.show_enable_pwd_var = tk.BooleanVar(value=False)
        self.port_var = tk.StringVar(value="23")
        self.enable_cmd_var = tk.StringVar(value="EN")
        self.workers_var = tk.StringVar(value="5")
        self.stagger_delay_var = tk.StringVar(value="2")
        self.retries_var = tk.StringVar(value="1")
        self.skip_upgraded_var = tk.BooleanVar(value=True)
        self.verify_startup_var = tk.BooleanVar(value=True)
        self.verify_cmd_var = tk.StringVar(value="")
        self.run_save_var = tk.BooleanVar(value=True)
        self.save_cmd_var = tk.StringVar(value="write")
        self.auto_export_var = tk.BooleanVar(value=True)
        self.connect_timeout_var = tk.StringVar(value="10")
        self.idle_timeout_var = tk.StringVar(value="180")
        self.max_timeout_var = tk.StringVar(value="900")
        self.output_dir_var = tk.StringVar(value=str(self.base_dir / "reports"))
        self.ip_count_var = tk.StringVar(value="0 valid IPs")
        self.status_badge_var = tk.StringVar(value="IDLE")
        self.summary_var = tk.StringVar(value="Done: 0/0  |  Success: 0  |  Failed: 0")
        self.kpi_total_var = tk.StringVar(value="Total: 0")
        self.kpi_running_var = tk.StringVar(value="Running: 0")
        self.kpi_success_var = tk.StringVar(value="Success: 0")
        self.kpi_failed_var = tk.StringVar(value="Failed: 0")
        self.elapsed_var = tk.StringVar(value="Elapsed: 0s")
        self.console_filter_var = tk.StringVar(value="All Routers")

    def _apply_window_icon(self) -> None:
        ico_path = _resource_path("assets/railtel_logo.ico")
        if ico_path.exists():
            try:
                self.root.iconbitmap(default=str(ico_path))
            except tk.TclError:
                pass
        png_path = _resource_path("assets/railtel_icon_64.png")
        if png_path.exists():
            try:
                icon = tk.PhotoImage(file=str(png_path))
                self._window_icon = icon
                self.root.iconphoto(True, icon)
                return
            except tk.TclError:
                pass
        try:
            icon = tk.PhotoImage(width=16, height=16)
            icon.put("#0B1528", to=(0, 0, 16, 16))
            icon.put("#00A8E8", to=(1, 1, 15, 15))
            icon.put("#0B1528", to=(3, 3, 13, 13))
            icon.put("#38BDF8", to=(5, 5, 11, 11))
            icon.put("#FFFFFF", to=(7, 7, 9, 9))
            self._window_icon = icon
            self.root.iconphoto(True, icon)
        except tk.TclError:
            pass

    def _configure_styles(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        bg_main = "#F1F5F9"
        header_bg = "#0B1528"
        mode_bg = "#15233D"
        card_bg = "#FFFFFF"
        border_col = "#CBD5E1"
        text_dark = "#0F172A"
        text_muted = "#64748B"
        self.root.configure(bg=bg_main)

        style.configure("TFrame", background=bg_main)
        style.configure("Footer.TFrame", background="#FFFFFF")
        style.configure("TPanedwindow", background=bg_main)
        style.configure("CardInner.TFrame", background=card_bg)
        style.configure("CardInner.TLabel", background=card_bg, foreground="#1E293B", font=("Segoe UI", 9))
        style.configure("CardInner.TCheckbutton", background=card_bg, foreground="#1E293B", font=("Segoe UI", 9))
        style.map("CardInner.TCheckbutton", background=[("active", card_bg)])
        style.configure("Muted.TLabel", background=card_bg, foreground=text_muted, font=("Segoe UI", 8))

        style.configure("TEntry", padding=(6, 4), fieldbackground="#FFFFFF", bordercolor="#CBD5E1")
        style.configure("TCombobox", padding=(6, 4), fieldbackground="#FFFFFF", bordercolor="#CBD5E1")

        style.configure("Header.TFrame", background=header_bg)
        style.configure("HeaderMode.TFrame", background=mode_bg)
        style.configure("HeaderTitle.TLabel", background=header_bg, foreground="#FFFFFF", font=("Segoe UI", 16, "bold"))
        style.configure("HeaderSub.TLabel", background=header_bg, foreground="#7DD3FC", font=("Segoe UI", 9))
        style.configure("HeaderMeta.TLabel", background=header_bg, foreground="#94A3B8", font=("Segoe UI", 8))
        style.configure(
            "Header.TRadiobutton",
            background=mode_bg,
            foreground="#E2E8F0",
            font=("Segoe UI", 9, "bold"),
            padding=(10, 5),
        )
        style.map(
            "Header.TRadiobutton",
            background=[("active", "#1E3A5F"), ("selected", "#0284C7")],
            foreground=[("selected", "#FFFFFF"), ("active", "#FFFFFF")],
        )

        style.configure("Primary.TButton", font=("Segoe UI", 9, "bold"), padding=(15, 7), borderwidth=1, bordercolor="#16A34A")
        style.map(
            "Primary.TButton",
            background=[("!disabled", "#16A34A"), ("active", "#15803D"), ("disabled", "#94A3B8")],
            bordercolor=[("!disabled", "#16A34A"), ("active", "#15803D"), ("disabled", "#94A3B8")],
            foreground=[("!disabled", "#FFFFFF"), ("disabled", "#F1F5F9")],
        )
        style.configure("Info.TButton", font=("Segoe UI", 9, "bold"), padding=(13, 7), borderwidth=1, bordercolor="#0284C7")
        style.map(
            "Info.TButton",
            background=[("!disabled", "#0284C7"), ("active", "#0369A1"), ("disabled", "#94A3B8")],
            bordercolor=[("!disabled", "#0284C7"), ("active", "#0369A1"), ("disabled", "#94A3B8")],
            foreground=[("!disabled", "#FFFFFF"), ("disabled", "#F1F5F9")],
        )
        style.configure("AccentSmall.TButton", font=("Segoe UI", 8, "bold"), padding=(9, 4), borderwidth=1, bordercolor="#0284C7")
        style.map(
            "AccentSmall.TButton",
            background=[("!disabled", "#0284C7"), ("active", "#0369A1"), ("disabled", "#94A3B8")],
            bordercolor=[("!disabled", "#0284C7"), ("active", "#0369A1"), ("disabled", "#94A3B8")],
            foreground=[("!disabled", "#FFFFFF"), ("disabled", "#F1F5F9")],
        )
        style.configure("Danger.TButton", font=("Segoe UI", 9, "bold"), padding=(13, 7), borderwidth=1, bordercolor="#DC2626")
        style.map(
            "Danger.TButton",
            background=[("!disabled", "#DC2626"), ("active", "#B91C1C"), ("disabled", "#CBD5E1")],
            bordercolor=[("!disabled", "#DC2626"), ("active", "#B91C1C"), ("disabled", "#CBD5E1")],
            foreground=[("!disabled", "#FFFFFF"), ("disabled", "#64748B")],
        )
        style.configure("Action.TButton", font=("Segoe UI", 9), padding=(11, 6), borderwidth=1, bordercolor=border_col)
        style.map(
            "Action.TButton",
            background=[("!disabled", "#FFFFFF"), ("active", "#E2E8F0"), ("disabled", "#F8FAFC")],
            foreground=[("!disabled", text_dark), ("disabled", "#94A3B8")],
        )
        style.configure("Small.TButton", font=("Segoe UI", 8), padding=(8, 4), borderwidth=1, bordercolor=border_col)
        style.map(
            "Small.TButton",
            background=[("!disabled", "#F8FAFC"), ("active", "#E2E8F0"), ("disabled", "#F1F5F9")],
            foreground=[("!disabled", "#1E293B"), ("disabled", "#94A3B8")],
        )

        style.configure(
            "Accent.Horizontal.TProgressbar",
            troughcolor="#E2E8F0",
            background="#0284C7",
            bordercolor="#E2E8F0",
            lightcolor="#38BDF8",
            darkcolor="#0369A1",
            thickness=14,
        )

        style.configure("Treeview", font=("Segoe UI", 9), rowheight=28, background="#FFFFFF", fieldbackground="#FFFFFF")
        style.configure(
            "Treeview.Heading",
            font=("Segoe UI", 9, "bold"),
            background="#F1F5F9",
            foreground=text_dark,
            relief="flat",
            padding=(6, 6),
        )
        style.map("Treeview.Heading", background=[("active", "#E2E8F0")])
        style.map("Treeview", background=[("selected", "#DBEAFE")], foreground=[("selected", "#0F172A")])

    def _make_card(
        self,
        parent: tk.Misc,
        step_num: str,
        title: str,
        right_badge_text: str = "",
        right_badge_var: Optional[tk.StringVar] = None,
        right_badge_bg: str = "#E0F2FE",
        right_badge_fg: str = "#0369A1",
    ) -> Tuple[tk.Frame, tk.Frame, tk.Frame]:
        """Create a modern bordered white card with a crisp header strip and numbered step badge."""
        outer = tk.Frame(parent, bg="#CBD5E1", padx=1, pady=1)
        card = tk.Frame(outer, bg="#FFFFFF")
        card.pack(fill="both", expand=True)

        hdr = tk.Frame(card, bg="#F8FAFC", padx=10, pady=6)
        hdr.pack(fill="x")
        if step_num:
            tk.Label(
                hdr,
                text=step_num,
                bg="#0284C7",
                fg="#FFFFFF",
                font=("Segoe UI", 8, "bold"),
                padx=6,
                pady=1,
            ).pack(side="left", padx=(0, 8))
        tk.Label(
            hdr,
            text=title,
            bg="#F8FAFC",
            fg="#0F172A",
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left")

        if right_badge_var is not None or right_badge_text:
            badge_kwargs = dict(
                bg=right_badge_bg,
                fg=right_badge_fg,
                font=("Segoe UI", 8, "bold"),
                padx=8,
                pady=2,
            )
            if right_badge_var is not None:
                tk.Label(hdr, textvariable=right_badge_var, **badge_kwargs).pack(side="right")
            else:
                tk.Label(hdr, text=right_badge_text, **badge_kwargs).pack(side="right")

        tk.Frame(card, bg="#E2E8F0", height=1).pack(fill="x")
        body = tk.Frame(card, bg="#FFFFFF", padx=10, pady=8)
        body.pack(fill="both", expand=True)
        return outer, body, hdr

    # ------------------------------------------------------------------
    # UI Construction
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        # Top Branded Hero Header Bar
        header = tk.Frame(self.root, bg="#0B1528", padx=16, pady=10)
        header.pack(fill="x")
        tk.Frame(self.root, bg="#00A8E8", height=2).pack(fill="x")
        tk.Frame(self.root, bg="#0284C7", height=1).pack(fill="x")

        brand_left = tk.Frame(header, bg="#0B1528")
        brand_left.pack(side="left", fill="y")

        logo_path = _resource_path("assets/railtel_logo_header.png")
        if logo_path.exists():
            try:
                self._logo_photo = tk.PhotoImage(file=str(logo_path))
                logo_border = tk.Frame(brand_left, bg="#00A8E8", padx=1, pady=1)
                logo_border.pack(side="left", padx=(0, 12))
                logo_card = tk.Frame(logo_border, bg="#FFFFFF", padx=3, pady=2)
                logo_card.pack()
                tk.Label(logo_card, image=self._logo_photo, bg="#FFFFFF", borderwidth=0).pack()
            except tk.TclError:
                self._logo_photo = None

        title_box = tk.Frame(brand_left, bg="#0B1528")
        title_box.pack(side="left", fill="y", pady=2)
        tk.Label(
            title_box,
            text=APP_NAME,
            bg="#0B1528",
            fg="#FFFFFF",
            font=("Segoe UI", 16, "bold"),
        ).pack(anchor="w")
        tk.Label(
            title_box,
            text=f"RailTel NOC  •  Multi-Vendor Telnet OS Automation  •  v{APP_VERSION}",
            bg="#0B1528",
            fg="#7DD3FC",
            font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(1, 0))
        tk.Label(
            title_box,
            text="Safe Mode: No Auto-Reboot  •  Passwords Never Saved to Disk",
            bg="#0B1528",
            fg="#94A3B8",
            font=("Segoe UI", 8),
        ).pack(anchor="w", pady=(2, 0))

        right_hdr = tk.Frame(header, bg="#0B1528")
        right_hdr.pack(side="right", pady=6)

        mode_border = tk.Frame(right_hdr, bg="#263B5E", padx=1, pady=1)
        mode_border.pack(side="left", padx=(0, 12))
        mode_box = ttk.Frame(mode_border, style="HeaderMode.TFrame", padding=(4, 3))
        mode_box.pack()
        rb_dummy = ttk.Radiobutton(
            mode_box,
            text="Dummy Run",
            variable=self.mode_var,
            value=ExecutionMode.SIMULATED.value,
            style="Header.TRadiobutton",
        )
        rb_dummy.pack(side="left", padx=(0, 4))
        rb_live = ttk.Radiobutton(
            mode_box,
            text="Live Upgrade",
            variable=self.mode_var,
            value=ExecutionMode.LIVE.value,
            style="Header.TRadiobutton",
        )
        rb_live.pack(side="left", padx=(4, 0))
        self._mode_radiobuttons = [rb_dummy, rb_live]

        badge_border = tk.Frame(right_hdr, bg="#38BDF8", padx=1, pady=1)
        badge_border.pack(side="left")
        self.status_badge = tk.Label(
            badge_border,
            textvariable=self.status_badge_var,
            bg="#0284C7",
            fg="#FFFFFF",
            font=("Segoe UI", 9, "bold"),
            padx=14,
            pady=6,
        )
        self.status_badge.pack()

        # Footer Progress Bar & Author Signature (pack side="bottom" BEFORE main_pane so it is NEVER clipped)
        footer_wrap = tk.Frame(self.root, bg="#F8FAFC")
        footer_wrap.pack(side="bottom", fill="x")
        tk.Frame(footer_wrap, bg="#CBD5E1", height=1).pack(fill="x")
        footer = ttk.Frame(footer_wrap, style="Footer.TFrame", padding=(12, 6, 12, 6))
        footer.pack(fill="x")
        self.progress = ttk.Progressbar(
            footer,
            mode="determinate",
            maximum=100,
            style="Accent.Horizontal.TProgressbar",
        )
        self.progress.pack(side="left", fill="x", expand=True, padx=(0, 14))

        self._author_badge_frame = tk.Frame(footer, bg="#38BDF8", padx=1, pady=1)
        self._author_badge_frame.pack(side="right")
        self.author_label = tk.Label(
            self._author_badge_frame,
            text="By Nitesh",
            bg="#0F172A",
            fg="#E0F2FE",
            font=("Segoe UI", 9, "bold italic"),
            padx=10,
            pady=2,
        )
        self.author_label.pack()

        tk.Frame(footer, bg="#CBD5E1", width=1, height=16).pack(side="right", padx=(10, 10))

        self.summary_label = tk.Label(
            footer,
            textvariable=self.summary_var,
            bg="#F8FAFC",
            fg="#0F172A",
            font=("Segoe UI", 9, "bold"),
        )
        self.summary_label.pack(side="right")

        self.elapsed_label = tk.Label(
            footer,
            textvariable=self.elapsed_var,
            bg="#F8FAFC",
            fg="#475569",
            font=("Segoe UI", 9),
        )
        self.elapsed_label.pack(side="right", padx=(0, 14))

        # Main Vertical Split
        main_pane = ttk.PanedWindow(self.root, orient="vertical")
        main_pane.pack(fill="both", expand=True, padx=12, pady=(8, 4))
        self._main_pane = main_pane

        top_container = ttk.Frame(main_pane)
        bottom_container = ttk.Frame(main_pane)
        main_pane.add(top_container, weight=5)
        main_pane.add(bottom_container, weight=5)

        # Action Bar (pack side="bottom" BEFORE upper_split so it is NEVER clipped by sash resizing)
        self._build_action_bar(top_container)

        # Upper Horizontal Split: Left (IPs + Creds) | Right (Commands + Options)
        upper_split = ttk.PanedWindow(top_container, orient="horizontal")
        upper_split.pack(fill="both", expand=True)

        left_col = ttk.Frame(upper_split)
        right_col = ttk.Frame(upper_split)
        upper_split.add(left_col, weight=4)
        upper_split.add(right_col, weight=6)

        # Pack fixed-height bottom cards FIRST so flexible text cards absorb resizing
        self._build_credentials_card(left_col)
        self._build_ip_card(left_col)
        self._build_options_card(right_col)
        self._build_commands_card(right_col)

        # Bottom Split: Table | Console
        bottom_split = ttk.PanedWindow(bottom_container, orient="vertical")
        bottom_split.pack(fill="both", expand=True)
        self._bottom_split = bottom_split
        self._build_status_table(bottom_split)
        self._build_console_panel(bottom_split)

    def _build_ip_card(self, parent: ttk.Frame) -> None:
        outer, inner, _ = self._make_card(
            parent,
            step_num="1",
            title="Router Target IPs",
            right_badge_var=self.ip_count_var,
            right_badge_bg="#E0F2FE",
            right_badge_fg="#0369A1",
        )
        outer.pack(fill="both", expand=True, padx=(0, 6), pady=(0, 6))

        btn_row = tk.Frame(inner, bg="#FFFFFF")
        btn_row.pack(fill="x", pady=(0, 5))
        ttk.Button(btn_row, text="Load IPs (.txt/.csv)", style="Small.TButton", command=self._load_ips_file).pack(side="left")
        ttk.Button(btn_row, text="Clear", style="Small.TButton", command=self._clear_ips).pack(side="left", padx=6)
        tk.Label(
            btn_row,
            text="One per line, comma, or space",
            bg="#FFFFFF",
            fg="#64748B",
            font=("Segoe UI", 8),
        ).pack(side="right")

        self.ips_text = scrolledtext.ScrolledText(
            inner,
            height=3,
            font=("Consolas", 9),
            bg="#F8FAFC",
            fg="#0F172A",
            wrap="word",
            relief="solid",
            borderwidth=1,
            highlightthickness=0,
        )
        self.ips_text.pack(fill="both", expand=True)
        self.ips_text.bind("<KeyRelease>", lambda _e: self._update_ip_counter())

    def _build_credentials_card(self, parent: ttk.Frame) -> None:
        outer, inner, _ = self._make_card(
            parent,
            step_num="2",
            title="Login & Enable Credentials",
            right_badge_text="Not Saved to Disk",
            right_badge_bg="#DCFCE7",
            right_badge_fg="#166534",
        )
        outer.pack(side="bottom", fill="x", padx=(0, 6), pady=(0, 2))
        inner.columnconfigure(1, weight=1)

        ttk.Label(inner, text="Login ID:", style="CardInner.TLabel").grid(row=0, column=0, sticky="w", pady=2)
        ttk.Entry(inner, textvariable=self.login_id_var).grid(row=0, column=1, columnspan=2, sticky="ew", padx=(6, 0), pady=2)

        ttk.Label(inner, text="Login Password:", style="CardInner.TLabel").grid(row=1, column=0, sticky="w", pady=2)
        self.login_pwd_entry = ttk.Entry(inner, textvariable=self.login_password_var, show="*")
        self.login_pwd_entry.grid(row=1, column=1, sticky="ew", padx=(6, 4), pady=2)
        ttk.Checkbutton(
            inner,
            text="Show",
            variable=self.show_login_pwd_var,
            style="CardInner.TCheckbutton",
            command=lambda: self.login_pwd_entry.configure(show="" if self.show_login_pwd_var.get() else "*"),
        ).grid(row=1, column=2, sticky="w")

        self.use_enable_chk = ttk.Checkbutton(
            inner,
            text="Enable Password:",
            variable=self.use_enable_var,
            style="CardInner.TCheckbutton",
            command=self._on_use_enable_toggle,
        )
        self.use_enable_chk.grid(row=2, column=0, sticky="w", pady=2)
        self.enable_pwd_entry = ttk.Entry(inner, textvariable=self.enable_password_var, show="*")
        self.enable_pwd_entry.grid(row=2, column=1, sticky="ew", padx=(6, 4), pady=2)
        self.show_enable_pwd_chk = ttk.Checkbutton(
            inner,
            text="Show",
            variable=self.show_enable_pwd_var,
            style="CardInner.TCheckbutton",
            command=lambda: self.enable_pwd_entry.configure(show="" if self.show_enable_pwd_var.get() else "*"),
        )
        self.show_enable_pwd_chk.grid(row=2, column=2, sticky="w")

        mini = tk.Frame(inner, bg="#FFFFFF")
        mini.grid(row=3, column=0, columnspan=3, sticky="ew", pady=(6, 0))
        ttk.Label(mini, text="Port:", style="CardInner.TLabel").pack(side="left")
        ttk.Entry(mini, textvariable=self.port_var, width=5).pack(side="left", padx=(3, 8))
        ttk.Label(mini, text="Enable:", style="CardInner.TLabel").pack(side="left")
        self.enable_cmd_entry = ttk.Entry(mini, textvariable=self.enable_cmd_var, width=6)
        self.enable_cmd_entry.pack(side="left", padx=(3, 8))
        ttk.Label(mini, text="Workers:", style="CardInner.TLabel").pack(side="left")
        ttk.Entry(mini, textvariable=self.workers_var, width=4).pack(side="left", padx=(3, 8))
        ttk.Label(mini, text="Stagger(s):", style="CardInner.TLabel").pack(side="left")
        ttk.Entry(mini, textvariable=self.stagger_delay_var, width=4).pack(side="left", padx=(3, 8))
        ttk.Label(mini, text="Retries:", style="CardInner.TLabel").pack(side="left")
        ttk.Entry(mini, textvariable=self.retries_var, width=3).pack(side="left", padx=(3, 0))

        hint_bar = tk.Frame(inner, bg="#F0F9FF", padx=8, pady=3)
        hint_bar.grid(row=4, column=0, columnspan=3, sticky="ew", pady=(6, 0))
        tk.Label(
            hint_bar,
            text="Empty password auto-presses Enter  •  Untick Enable Password to skip EN",
            bg="#F0F9FF",
            fg="#0369A1",
            font=("Segoe UI", 8),
        ).pack(anchor="w")

    def _on_use_enable_toggle(self) -> None:
        state = "normal" if self.use_enable_var.get() else "disabled"
        if hasattr(self, "enable_pwd_entry"):
            self.enable_pwd_entry.configure(state=state)
        if hasattr(self, "show_enable_pwd_chk"):
            self.show_enable_pwd_chk.configure(state=state)
        if hasattr(self, "enable_cmd_entry"):
            self.enable_cmd_entry.configure(state=state)

    def _build_commands_card(self, parent: ttk.Frame) -> None:
        outer, inner, _ = self._make_card(
            parent,
            step_num="3",
            title="Vendor & OS Upgrade Commands",
            right_badge_var=self.selected_vendor_var,
            right_badge_bg="#E0F2FE",
            right_badge_fg="#0369A1",
        )
        outer.pack(fill="both", expand=True, padx=(6, 0), pady=(0, 6))

        vendor_wrap = tk.Frame(inner, bg="#E2E8F0", padx=1, pady=1)
        vendor_wrap.pack(fill="x", pady=(0, 5))
        vendor_bar = tk.Frame(vendor_wrap, bg="#F8FAFC", padx=8, pady=5)
        vendor_bar.pack(fill="x")
        tk.Label(vendor_bar, text="Vendor:", bg="#F8FAFC", fg="#0F172A", font=("Segoe UI", 9, "bold")).pack(side="left")
        self.vendor_combo = ttk.Combobox(
            vendor_bar,
            textvariable=self.selected_vendor_var,
            values=[p.name for p in self._vendor_profiles],
            state="readonly",
            width=22,
        )
        self.vendor_combo.pack(side="left", padx=(6, 8))
        self.vendor_combo.bind("<<ComboboxSelected>>", self._on_vendor_selected)

        self.add_vendor_btn = ttk.Button(
            vendor_bar, text="+ Add Vendor", style="AccentSmall.TButton", command=self._add_vendor_clicked
        )
        self.add_vendor_btn.pack(side="left", padx=(0, 4))
        self.edit_vendor_btn = ttk.Button(
            vendor_bar, text="Edit", style="Small.TButton", command=self._edit_vendor_clicked
        )
        self.edit_vendor_btn.pack(side="left", padx=(0, 4))
        self.save_vendor_btn = ttk.Button(
            vendor_bar, text="Save Vendor", style="Small.TButton", command=self._save_current_vendor_clicked
        )
        self.save_vendor_btn.pack(side="left", padx=(0, 4))
        self.delete_vendor_btn = ttk.Button(
            vendor_bar, text="Delete", style="Small.TButton", command=self._delete_vendor_clicked
        )
        self.delete_vendor_btn.pack(side="left", padx=(0, 4))
        ttk.Button(vendor_bar, text="Reset", style="Small.TButton", command=self._reset_default_commands).pack(side="right")

        top = tk.Frame(inner, bg="#FFFFFF")
        top.pack(fill="x", pady=(0, 3))
        tk.Label(
            top,
            text="Lines starting with '#' are comments. Reboot/reload/reset commands are automatically blocked.",
            bg="#FFFFFF",
            fg="#64748B",
            font=("Segoe UI", 8),
        ).pack(side="left")

        self.commands_text = scrolledtext.ScrolledText(
            inner,
            height=3,
            font=("Consolas", 9),
            bg="#F8FAFC",
            fg="#0F172A",
            wrap="none",
            relief="solid",
            borderwidth=1,
            highlightthickness=0,
        )
        self.commands_text.pack(fill="both", expand=True)
        self.commands_text.insert("1.0", "\n".join(DEFAULT_COMMANDS))

    def _build_options_card(self, parent: ttk.Frame) -> None:
        outer, inner, _ = self._make_card(
            parent,
            step_num="4",
            title="Verification, Save & Timeouts",
        )
        outer.pack(side="bottom", fill="x", padx=(6, 0), pady=(0, 2))

        row1 = tk.Frame(inner, bg="#FFFFFF")
        row1.pack(fill="x", pady=2)
        ttk.Checkbutton(
            row1,
            text="Verify:",
            variable=self.verify_startup_var,
            style="CardInner.TCheckbutton",
        ).pack(side="left")
        self.verify_cmd_entry = ttk.Entry(row1, textvariable=self.verify_cmd_var, width=18)
        self.verify_cmd_entry.pack(side="left", padx=(4, 12))
        ttk.Checkbutton(
            row1,
            text="Skip slot if already upgraded",
            variable=self.skip_upgraded_var,
            style="CardInner.TCheckbutton",
        ).pack(side="left", padx=(0, 12))
        ttk.Checkbutton(
            row1,
            text="Auto-save logs & Excel",
            variable=self.auto_export_var,
            style="CardInner.TCheckbutton",
        ).pack(side="left")

        row2 = tk.Frame(inner, bg="#FFFFFF")
        row2.pack(fill="x", pady=2)
        ttk.Checkbutton(
            row2,
            text="Save config on router:",
            variable=self.run_save_var,
            style="CardInner.TCheckbutton",
        ).pack(side="left")
        ttk.Entry(row2, textvariable=self.save_cmd_var, width=12).pack(side="left", padx=(6, 12))
        ttk.Label(row2, text="Connect(s):", style="CardInner.TLabel").pack(side="left")
        ttk.Entry(row2, textvariable=self.connect_timeout_var, width=5).pack(side="left", padx=(3, 8))
        ttk.Label(row2, text="Idle(s):", style="CardInner.TLabel").pack(side="left")
        ttk.Entry(row2, textvariable=self.idle_timeout_var, width=5).pack(side="left", padx=(3, 8))
        ttk.Label(row2, text="Max(s):", style="CardInner.TLabel").pack(side="left")
        ttk.Entry(row2, textvariable=self.max_timeout_var, width=5).pack(side="left", padx=(3, 0))

        row3 = tk.Frame(inner, bg="#FFFFFF")
        row3.pack(fill="x", pady=(4, 0))
        ttk.Label(row3, text="Output Folder:", style="CardInner.TLabel").pack(side="left")
        ttk.Entry(row3, textvariable=self.output_dir_var).pack(side="left", fill="x", expand=True, padx=6)
        ttk.Button(row3, text="Browse...", style="Small.TButton", command=self._browse_output_dir).pack(side="left")

    def _build_action_bar(self, parent: ttk.Frame) -> None:
        wrap = tk.Frame(parent, bg="#CBD5E1", padx=1, pady=1)
        wrap.pack(side="bottom", fill="x", pady=(8, 2))
        bar = tk.Frame(wrap, bg="#FFFFFF", padx=10, pady=7)
        bar.pack(fill="x")

        self.start_btn = ttk.Button(bar, text="▶  Start Upgrade", style="Primary.TButton", command=self._start_upgrade)
        self.start_btn.pack(side="left", padx=(0, 8))

        self.test_conn_btn = ttk.Button(bar, text="Test Connectivity", style="Info.TButton", command=self._start_connectivity_test)
        self.test_conn_btn.pack(side="left", padx=(0, 8))

        self.stop_btn = ttk.Button(bar, text="■  Stop", style="Danger.TButton", command=self._stop_execution, state="disabled")
        self.stop_btn.pack(side="left", padx=(0, 10))

        tk.Frame(bar, bg="#E2E8F0", width=1, height=24).pack(side="left", padx=(0, 10))

        self.save_settings_btn = ttk.Button(bar, text="Save Settings", style="Action.TButton", command=self._save_settings_clicked)
        self.save_settings_btn.pack(side="left", padx=(0, 8))

        self.load_failed_btn = ttk.Button(bar, text="Retry Failed", style="Action.TButton", command=self._load_failed_ips, state="disabled")
        self.load_failed_btn.pack(side="left", padx=(0, 8))

        self.open_dir_btn = ttk.Button(bar, text="Open Output Folder", style="Action.TButton", command=self._open_output_folder)
        self.open_dir_btn.pack(side="right")

        self.export_btn = ttk.Button(bar, text="Export Excel Report", style="Action.TButton", command=self._export_excel_clicked)
        self.export_btn.pack(side="right", padx=(0, 8))

    def _build_status_table(self, parent: ttk.PanedWindow) -> None:
        outer, table_wrap, hdr = self._make_card(
            parent,
            step_num="",
            title="Router Upgrade Status  (double-click a row for raw CLI transcript)",
        )
        parent.add(outer, weight=5)

        # Live KPI pills on the right of the Status Card header
        kpi_box = tk.Frame(hdr, bg="#F8FAFC")
        kpi_box.pack(side="right")
        for var, bg, fg in (
            (self.kpi_total_var, "#E2E8F0", "#0F172A"),
            (self.kpi_running_var, "#FEF3C7", "#92400E"),
            (self.kpi_success_var, "#DCFCE7", "#166534"),
            (self.kpi_failed_var, "#FEE2E2", "#991B1B"),
        ):
            tk.Label(
                kpi_box,
                textvariable=var,
                bg=bg,
                fg=fg,
                font=("Segoe UI", 8, "bold"),
                padx=8,
                pady=2,
            ).pack(side="left", padx=(4, 0))

        cols = ("ip", "hostname", "vendor", "status", "step", "downloads", "duration", "slot7_next", "slot8_next", "saved", "error")
        headings = {
            "ip": ("IP Address", 110),
            "hostname": ("Hostname", 105),
            "vendor": ("Vendor", 125),
            "status": ("Status", 88),
            "step": ("Current Step", 170),
            "downloads": ("DL", 60),
            "duration": ("Duration", 72),
            "slot7_next": ("Slot 7 / Verify", 145),
            "slot8_next": ("Slot 8 Next", 125),
            "saved": ("Saved", 76),
            "error": ("Details / Error", 220),
        }

        self.tree = ttk.Treeview(table_wrap, columns=cols, show="headings", selectmode="browse")
        for col in cols:
            text, width = headings[col]
            self.tree.heading(col, text=text)
            self.tree.column(col, width=width, anchor="w" if col in ("vendor", "step", "error", "slot7_next", "slot8_next") else "center")

        self.tree.tag_configure("EVEN", background="#FFFFFF", foreground="#0F172A")
        self.tree.tag_configure("ODD", background="#F8FAFC", foreground="#0F172A")
        self.tree.tag_configure("SUCCESS", background="#DCFCE7", foreground="#166534")
        self.tree.tag_configure("DRY-RUN OK", background="#E0F2FE", foreground="#075985")
        self.tree.tag_configure("REACHABLE", background="#DCFCE7", foreground="#166534")
        self.tree.tag_configure("RUNNING", background="#FEF3C7", foreground="#92400E")
        self.tree.tag_configure("FAILED", background="#FEE2E2", foreground="#991B1B")
        self.tree.tag_configure("UNREACHABLE", background="#FEE2E2", foreground="#991B1B")
        self.tree.tag_configure("STOPPED", background="#FFEDD5", foreground="#9A3412")

        yscroll = ttk.Scrollbar(table_wrap, orient="vertical", command=self.tree.yview)
        xscroll = ttk.Scrollbar(table_wrap, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        yscroll.grid(row=0, column=1, sticky="ns")
        xscroll.grid(row=1, column=0, sticky="ew")
        table_wrap.rowconfigure(0, weight=1)
        table_wrap.columnconfigure(0, weight=1)

        self.tree.bind("<<TreeviewSelect>>", self._on_table_select)
        self.tree.bind("<Double-1>", self._on_table_double_click)

    def _build_console_panel(self, parent: ttk.PanedWindow) -> None:
        outer, inner, hdr = self._make_card(
            parent,
            step_num="",
            title="Live Console Log",
        )
        parent.add(outer, weight=4)

        toolbar = tk.Frame(hdr, bg="#F8FAFC")
        toolbar.pack(side="right")
        tk.Label(toolbar, text="Filter:", bg="#F8FAFC", fg="#475569", font=("Segoe UI", 8, "bold")).pack(side="left")
        self.filter_combo = ttk.Combobox(
            toolbar,
            textvariable=self.console_filter_var,
            values=["All Routers"],
            state="readonly",
            width=18,
        )
        self.filter_combo.pack(side="left", padx=(5, 8))
        self.filter_combo.bind("<<ComboboxSelected>>", lambda _e: self._refresh_console())
        ttk.Button(toolbar, text="Copy", style="Small.TButton", command=self._copy_console).pack(side="left", padx=(0, 4))
        ttk.Button(toolbar, text="Clear", style="Small.TButton", command=self._clear_console).pack(side="left")

        self.console = scrolledtext.ScrolledText(
            inner,
            height=6,
            bg="#0B1220",
            fg="#E2E8F0",
            insertbackground="#FFFFFF",
            font=("Consolas", 9),
            state="disabled",
            wrap="word",
            relief="flat",
            borderwidth=0,
        )
        self.console.pack(fill="both", expand=True)
        self.console.tag_config("INFO", foreground="#E2E8F0")
        self.console.tag_config("CMD", foreground="#38BDF8")
        self.console.tag_config("OK", foreground="#4ADE80")
        self.console.tag_config("WARN", foreground="#FBBF24")
        self.console.tag_config("ERROR", foreground="#F87171")

    # ------------------------------------------------------------------
    # Vendor profile management
    # ------------------------------------------------------------------
    def _get_selected_vendor(self) -> VendorProfile:
        sel_name = self.selected_vendor_var.get().strip()
        for prof in self._vendor_profiles:
            if prof.name == sel_name:
                return prof
        return self._vendor_profiles[0]

    def _refresh_vendor_dropdown(self, select_name: Optional[str] = None) -> None:
        names = [p.name for p in self._vendor_profiles]
        self.vendor_combo.configure(values=names)
        if select_name and select_name in names:
            self.selected_vendor_var.set(select_name)
        elif self.selected_vendor_var.get() not in names:
            self.selected_vendor_var.set(names[0])
        current = self._get_selected_vendor()
        if hasattr(self, "delete_vendor_btn") and not self._is_running:
            self.delete_vendor_btn.configure(state="disabled" if current.builtin else "normal")

    def _apply_vendor_to_ui(self, profile: VendorProfile) -> None:
        self.commands_text.delete("1.0", "end")
        self.commands_text.insert("1.0", "\n".join(profile.commands))
        self.port_var.set(str(profile.port))
        self.use_enable_var.set(bool(profile.use_enable))
        self.enable_cmd_var.set(profile.enable_command)
        self.verify_startup_var.set(bool(profile.verify_startup))
        self.verify_cmd_var.set(profile.verify_command)
        self.skip_upgraded_var.set(bool(profile.skip_if_already_upgraded))
        self.run_save_var.set(bool(profile.run_save_command))
        self.save_cmd_var.set(profile.save_command)
        self._on_use_enable_toggle()
        if hasattr(self, "delete_vendor_btn") and not self._is_running:
            self.delete_vendor_btn.configure(state="disabled" if profile.builtin else "normal")

    def _on_vendor_selected(self, _event: tk.Event) -> None:
        profile = self._get_selected_vendor()
        self._apply_vendor_to_ui(profile)
        self._append_console("SYSTEM", "INFO", f"Switched vendor profile to '{profile.name}'.")

    def _add_vendor_clicked(self) -> None:
        existing_lower = {p.name.lower() for p in self._vendor_profiles}
        dlg = VendorDialog(self.root, mode="add", existing_names=existing_lower)
        self.root.wait_window(dlg)
        if dlg.result is None:
            return
        self._vendor_profiles.append(dlg.result)
        self._refresh_vendor_dropdown(select_name=dlg.result.name)
        self._apply_vendor_to_ui(dlg.result)
        try:
            self.settings_store.save(self._collect_settings())
        except OSError:
            pass
        self._append_console("SYSTEM", "OK", f"Added vendor profile '{dlg.result.name}'.")

    def _edit_vendor_clicked(self) -> None:
        current = self._get_selected_vendor()
        idx = self._vendor_profiles.index(current)
        existing_lower = {p.name.lower() for p in self._vendor_profiles if p is not current}
        dlg = VendorDialog(self.root, mode="edit", profile=current, existing_names=existing_lower)
        self.root.wait_window(dlg)
        if dlg.result is None:
            return
        self._vendor_profiles[idx] = dlg.result
        self._refresh_vendor_dropdown(select_name=dlg.result.name)
        self._apply_vendor_to_ui(dlg.result)
        try:
            self.settings_store.save(self._collect_settings())
        except OSError:
            pass
        self._append_console("SYSTEM", "OK", f"Updated vendor profile '{dlg.result.name}'.")

    def _save_current_vendor_clicked(self) -> None:
        current = self._get_selected_vendor()
        raw_lines = [ln.rstrip() for ln in self.commands_text.get("1.0", "end").splitlines() if ln.strip()]
        active_cmds = parse_commands("\n".join(raw_lines))
        enable_cmd = self.enable_cmd_var.get().strip()
        save_cmd = self.save_cmd_var.get().strip()
        verify_cmd = self.verify_cmd_var.get().strip()
        dangerous = has_dangerous_reboot_command(
            active_cmds + ([enable_cmd] if self.use_enable_var.get() else []) + [save_cmd, verify_cmd]
        )
        if dangerous:
            messagebox.showerror("Blocked Command", f"Reboot/reload/reset commands cannot be saved:\n\n{dangerous}")
            return
        port = self._safe_int(self.port_var.get(), -1)
        if not (1 <= port <= 65535):
            messagebox.showerror("Invalid Port", "Telnet port must be between 1 and 65535.")
            return
        current.commands = raw_lines
        current.port = port
        current.use_enable = bool(self.use_enable_var.get())
        current.enable_command = enable_cmd
        current.verify_startup = bool(self.verify_startup_var.get())
        current.verify_command = verify_cmd
        current.skip_if_already_upgraded = bool(self.skip_upgraded_var.get())
        current.run_save_command = bool(self.run_save_var.get())
        current.save_command = save_cmd
        try:
            self.settings_store.save(self._collect_settings())
        except OSError as exc:
            messagebox.showerror("Save Vendor Failed", f"Could not save vendor profile:\n{exc}")
            return
        self._append_console("SYSTEM", "OK", f"Saved vendor profile '{current.name}' to settings.")

    def _delete_vendor_clicked(self) -> None:
        current = self._get_selected_vendor()
        if current.builtin:
            messagebox.showinfo("Built-in Vendor", f"'{current.name}' is built-in and cannot be deleted.")
            return
        if not messagebox.askyesno("Delete Vendor", f"Delete vendor profile '{current.name}'?"):
            return
        self._vendor_profiles = [p for p in self._vendor_profiles if p is not current]
        self._refresh_vendor_dropdown(select_name=DEFAULT_VENDOR_NAME)
        self._apply_vendor_to_ui(self._get_selected_vendor())
        try:
            self.settings_store.save(self._collect_settings())
        except OSError:
            pass
        self._append_console("SYSTEM", "INFO", f"Deleted vendor profile '{current.name}'.")

    # ------------------------------------------------------------------
    # Settings & input helpers
    # ------------------------------------------------------------------
    def _collect_settings(self) -> dict:
        return {
            "login_id": self.login_id_var.get().strip(),
            "routers_text": self.ips_text.get("1.0", "end").strip(),
            "commands_text": self.commands_text.get("1.0", "end").strip(),
            "port": self._safe_int(self.port_var.get(), 23),
            "use_enable": bool(self.use_enable_var.get()),
            "enable_command": self.enable_cmd_var.get().strip(),
            "save_command": self.save_cmd_var.get().strip(),
            "verify_startup": bool(self.verify_startup_var.get()),
            "verify_command": self.verify_cmd_var.get().strip(),
            "run_save_command": bool(self.run_save_var.get()),
            "auto_export": bool(self.auto_export_var.get()),
            "max_workers": self._safe_int(self.workers_var.get(), 5),
            "skip_if_already_upgraded": bool(self.skip_upgraded_var.get()),
            "stagger_delay": self._safe_float(self.stagger_delay_var.get(), 2.0),
            "download_retries": self._safe_int(self.retries_var.get(), 1),
            "connect_timeout": self._safe_float(self.connect_timeout_var.get(), 10.0),
            "download_idle_timeout": self._safe_float(self.idle_timeout_var.get(), 180.0),
            "download_max_timeout": self._safe_float(self.max_timeout_var.get(), 900.0),
            "output_dir": self.output_dir_var.get().strip() or str(self.base_dir / "reports"),
            "selected_vendor": self.selected_vendor_var.get().strip() or DEFAULT_VENDOR_NAME,
            "vendor_profiles": [p.to_dict() for p in self._vendor_profiles],
        }

    def _load_settings_into_ui(self) -> None:
        data = self.settings_store.load()
        loaded_profiles: List[VendorProfile] = []
        for entry in data.get("vendor_profiles", []):
            prof = VendorProfile.from_dict(entry)
            if prof is not None:
                loaded_profiles.append(prof)
        self._vendor_profiles = loaded_profiles if loaded_profiles else default_vendor_profiles()
        selected = str(data.get("selected_vendor") or DEFAULT_VENDOR_NAME)
        self._refresh_vendor_dropdown(select_name=selected)

        self.login_id_var.set(str(data.get("login_id", "")))
        self.ips_text.delete("1.0", "end")
        if data.get("routers_text"):
            self.ips_text.insert("1.0", str(data["routers_text"]))
        self.commands_text.delete("1.0", "end")
        self.commands_text.insert("1.0", str(data.get("commands_text") or "\n".join(DEFAULT_COMMANDS)))
        self.port_var.set(str(data.get("port", 23)))
        self.use_enable_var.set(bool(data.get("use_enable", True)))
        self.enable_cmd_var.set(str(data.get("enable_command", "EN")))
        self.save_cmd_var.set(str(data.get("save_command", "write")))
        self.verify_startup_var.set(bool(data.get("verify_startup", True)))
        self.verify_cmd_var.set(str(data.get("verify_command", "")))
        self.run_save_var.set(bool(data.get("run_save_command", True)))
        self.auto_export_var.set(bool(data.get("auto_export", True)))
        self.workers_var.set(str(data.get("max_workers", 5)))
        self.skip_upgraded_var.set(bool(data.get("skip_if_already_upgraded", True)))
        self.stagger_delay_var.set(str(data.get("stagger_delay", 2.0)))
        self.retries_var.set(str(data.get("download_retries", 1)))
        self.connect_timeout_var.set(str(data.get("connect_timeout", 10.0)))
        self.idle_timeout_var.set(str(data.get("download_idle_timeout", 180.0)))
        self.max_timeout_var.set(str(data.get("download_max_timeout", 900.0)))
        self.output_dir_var.set(str(data.get("output_dir", str(self.base_dir / "reports"))))
        self._on_use_enable_toggle()

    def _save_settings_clicked(self) -> None:
        try:
            self.settings_store.save(self._collect_settings())
        except OSError as exc:
            messagebox.showerror("Save Settings Failed", f"Could not save settings:\n{exc}")
            return
        self._append_console("SYSTEM", "OK", f"Saved non-secret settings to {self.settings_store.path.name} (passwords excluded).")

    def _load_ips_file(self) -> None:
        path = filedialog.askopenfilename(
            title="Select Router IP List",
            filetypes=[("Text or CSV files", "*.txt *.csv"), ("All files", "*.*")],
        )
        if not path:
            return
        try:
            content = Path(path).read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            messagebox.showerror("Read Error", f"Failed to read file:\n{exc}")
            return
        self.ips_text.delete("1.0", "end")
        self.ips_text.insert("1.0", content.strip())
        self._update_ip_counter()

    def _clear_ips(self) -> None:
        self.ips_text.delete("1.0", "end")
        self._update_ip_counter()

    def _reset_default_commands(self) -> None:
        current = self._get_selected_vendor()
        if current.builtin:
            default_ler = default_vendor_profiles()[0]
            current.commands = list(default_ler.commands)
            self._apply_vendor_to_ui(default_ler)
        else:
            self._apply_vendor_to_ui(current)

    def _browse_output_dir(self) -> None:
        chosen = filedialog.askdirectory(title="Select Output Folder for Logs & Reports")
        if chosen:
            self.output_dir_var.set(chosen)

    def _update_ip_counter(self) -> None:
        valid, invalid = parse_ip_list(self.ips_text.get("1.0", "end"))
        if invalid:
            self.ip_count_var.set(f"{len(valid)} valid IPs | {len(invalid)} invalid")
        else:
            self.ip_count_var.set(f"{len(valid)} valid IPs")

    @staticmethod
    def _safe_int(text: str, default: int) -> int:
        try:
            return int(text.strip())
        except ValueError:
            return default

    @staticmethod
    def _safe_float(text: str, default: float) -> float:
        try:
            return float(text.strip())
        except ValueError:
            return default

    def _build_config(self, require_creds_and_cmds: bool) -> Optional[UpgradeConfig]:
        mode = ExecutionMode(self.mode_var.get())
        raw_ips = self.ips_text.get("1.0", "end")
        valid_ips, invalid_ips = parse_ip_list(raw_ips)
        if invalid_ips:
            sample = ", ".join(invalid_ips[:8])
            messagebox.showerror("Invalid IP Addresses", f"Please fix invalid IP entries:\n{sample}")
            return None
        if not valid_ips:
            if require_creds_and_cmds and mode == ExecutionMode.SIMULATED:
                valid_ips = ["127.0.0.1"]
            else:
                messagebox.showwarning("No Routers", "Please enter at least one valid IPv4 router address.")
                return None

        port = self._safe_int(self.port_var.get(), -1)
        if not (1 <= port <= 65535):
            messagebox.showerror("Invalid Port", "Telnet port must be between 1 and 65535.")
            return None

        workers = self._safe_int(self.workers_var.get(), 0)
        if not (1 <= workers <= 50):
            messagebox.showerror("Invalid Workers", "Parallel workers must be between 1 and 50.")
            return None

        stagger_delay = self._safe_float(self.stagger_delay_var.get(), -1.0)
        if stagger_delay < 0:
            messagebox.showerror("Invalid Stagger", "Stagger delay must be 0 or greater seconds.")
            return None

        download_retries = self._safe_int(self.retries_var.get(), -1)
        if download_retries < 0 or download_retries > 5:
            messagebox.showerror("Invalid Retries", "Download retries must be between 0 and 5.")
            return None

        connect_timeout = self._safe_float(self.connect_timeout_var.get(), 0.0)
        idle_timeout = self._safe_float(self.idle_timeout_var.get(), 0.0)
        max_timeout = self._safe_float(self.max_timeout_var.get(), 0.0)
        if connect_timeout <= 0 or idle_timeout <= 0 or max_timeout <= 0:
            messagebox.showerror("Invalid Timeout", "All timeout values must be greater than 0 seconds.")
            return None

        commands = parse_commands(self.commands_text.get("1.0", "end"))
        use_enable = bool(self.use_enable_var.get())
        enable_cmd = self.enable_cmd_var.get().strip() or "EN"
        save_cmd = self.save_cmd_var.get().strip()
        verify_cmd = self.verify_cmd_var.get().strip()
        login_id = self.login_id_var.get().strip()
        login_pwd = self.login_password_var.get()
        enable_pwd = self.enable_password_var.get()
        profile = self._get_selected_vendor()

        if require_creds_and_cmds:
            if not commands:
                messagebox.showwarning("No Commands", "Please enter at least one OS upgrade command.")
                return None
            to_check = list(commands)
            if use_enable:
                to_check.append(enable_cmd)
            if self.run_save_var.get() and save_cmd:
                to_check.append(save_cmd)
            if self.verify_startup_var.get() and verify_cmd:
                to_check.append(verify_cmd)
            dangerous = has_dangerous_reboot_command(to_check)
            if dangerous:
                messagebox.showerror(
                    "Blocked Command",
                    f"Reboot/reload/reset commands are blocked for safety:\n\n{dangerous}",
                )
                return None
            if mode == ExecutionMode.LIVE and not login_id:
                messagebox.showwarning("Missing Login ID", "Please enter the router Login ID before starting a Live Upgrade.")
                return None
            if mode == ExecutionMode.SIMULATED and not login_id:
                login_id = "sim.engineer"

        return UpgradeConfig(
            routers=valid_ips,
            login_id=login_id,
            login_password=login_pwd,
            enable_password=enable_pwd if use_enable else "",
            commands=commands,
            port=port,
            enable_command=enable_cmd,
            verify_startup=bool(self.verify_startup_var.get()),
            run_save_command=bool(self.run_save_var.get()),
            save_command=save_cmd,
            connect_timeout=connect_timeout,
            command_timeout=30.0,
            download_idle_timeout=idle_timeout,
            download_max_timeout=max_timeout,
            max_workers=workers,
            skip_if_already_upgraded=bool(self.skip_upgraded_var.get()),
            stagger_delay=stagger_delay,
            download_retries=download_retries,
            mode=mode,
            output_dir=self.output_dir_var.get().strip() or str(self.base_dir / "reports"),
            vendor_name=profile.name,
            use_enable=use_enable,
            verify_command=verify_cmd,
            require_strict_success=profile.require_strict_success,
            success_pattern=profile.success_pattern,
        )

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------
    def _set_running_state(self, running: bool, badge_text: str, badge_bg: str) -> None:
        self._is_running = running
        if running:
            import time as _t
            self._batch_start_time = _t.monotonic()
            self.elapsed_var.set("Elapsed: 0s")
        self.status_badge_var.set(badge_text)
        self.status_badge.configure(bg=badge_bg)
        state_idle = "disabled" if running else "normal"
        self.start_btn.configure(state=state_idle)
        self.test_conn_btn.configure(state=state_idle)
        self.save_settings_btn.configure(state=state_idle)
        self.stop_btn.configure(state="normal" if running else "disabled")
        if hasattr(self, "vendor_combo"):
            self.vendor_combo.configure(state="disabled" if running else "readonly")
        for btn_attr in ("add_vendor_btn", "edit_vendor_btn", "save_vendor_btn"):
            if hasattr(self, btn_attr):
                getattr(self, btn_attr).configure(state=state_idle)
        if hasattr(self, "delete_vendor_btn"):
            can_del = (not running) and (not self._get_selected_vendor().builtin)
            self.delete_vendor_btn.configure(state="normal" if can_del else "disabled")
        self._update_load_failed_state()

    def _has_retryable_results(self) -> bool:
        return any(
            res.status in (RouterStatus.FAILED, RouterStatus.UNREACHABLE, RouterStatus.STOPPED)
            for res in self._results.values()
        )

    def _update_load_failed_state(self) -> None:
        if hasattr(self, "load_failed_btn"):
            can_load = (not self._is_running) and self._has_retryable_results()
            self.load_failed_btn.configure(state="normal" if can_load else "disabled")

    def _load_failed_ips(self) -> None:
        failed_ips = [
            res.ip
            for res in self._results.values()
            if res.status in (RouterStatus.FAILED, RouterStatus.UNREACHABLE, RouterStatus.STOPPED)
        ]
        if not failed_ips:
            return
        self.ips_text.delete("1.0", "end")
        self.ips_text.insert("1.0", "\n".join(failed_ips))
        self._update_ip_counter()
        self._append_console("SYSTEM", "INFO", f"Loaded {len(failed_ips)} failed/stopped router IP(s) for retry.")

    def _populate_table(self, ips: List[str], total_cmds: int) -> None:
        for item in self.tree.get_children():
            self.tree.delete(item)
        self._results.clear()
        self._row_ids.clear()
        vendor = self._get_selected_vendor().name
        for idx, ip in enumerate(ips):
            res = RouterResult(ip=ip, downloads_total=total_cmds, vendor_name=vendor)
            self._results[ip] = res
            tag = "ODD" if idx % 2 else "EVEN"
            row_id = self.tree.insert(
                "",
                "end",
                values=(ip, "", vendor, "PENDING", "Queued", f"0/{total_cmds}", "", "", "", "No", ""),
                tags=(tag,),
            )
            self._row_ids[ip] = row_id
        self.filter_combo.configure(values=["All Routers"] + ips)
        self.console_filter_var.set("All Routers")
        self.progress.configure(value=0, maximum=max(1, len(ips)))
        self._update_summary()

    def _start_connectivity_test(self) -> None:
        cfg = self._build_config(require_creds_and_cmds=False)
        if not cfg:
            return
        self._stop_event.clear()
        self._populate_table(cfg.routers, len(cfg.commands))
        self._set_running_state(True, "TESTING", "#D68910")
        self._append_console("SYSTEM", "INFO", f"Testing TCP Telnet port {cfg.port} on {len(cfg.routers)} router(s)...")

        def worker() -> None:
            results: List[RouterResult] = []
            try:
                runner = BatchUpgradeRunner(
                    cfg,
                    log_cb=lambda ip, lvl, msg: self._event_queue.put(("log", ip, lvl, msg)),
                    stop_event=self._stop_event,
                    update_cb=lambda res: self._event_queue.put(("update", res)),
                )
                results = runner.run_reachability_checks()
            except Exception as exc:
                self._event_queue.put(("log", "SYSTEM", "ERROR", f"Connectivity test crashed: {exc}"))
            finally:
                self._event_queue.put(("done", results, None, "TEST"))

        self._worker_thread = threading.Thread(target=worker, daemon=True)
        self._worker_thread.start()

    def _start_upgrade(self) -> None:
        cfg = self._build_config(require_creds_and_cmds=True)
        if not cfg:
            return

        if cfg.mode == ExecutionMode.LIVE:
            cmds_preview = "\n".join(f"  - {c}" for c in cfg.commands)
            pwd_note = "Entered" if cfg.login_password else "Empty (press Enter)"
            if cfg.use_enable:
                en_pwd_note = "Entered" if cfg.enable_password else "Empty (press Enter)"
                en_note = f"ON ({cfg.enable_command}, password: {en_pwd_note})"
            else:
                en_note = "OFF (skipped)"
            save_note = f"Save command: {cfg.save_command}" if (cfg.run_save_command and cfg.save_command) else "Save command: DISABLED"
            if cfg.verify_startup:
                verify_note = f"Verify: {cfg.verify_command}" if cfg.verify_command else "Verify: sh startup slot <N>"
            else:
                verify_note = "Verify: DISABLED"
            ok = messagebox.askyesno(
                "Confirm Live Router Upgrade",
                f"Start LIVE Telnet upgrade on {len(cfg.routers)} router(s)?\n\n"
                f"Vendor: {cfg.vendor_name}\n"
                f"Login Password: {pwd_note}\n"
                f"Enable Mode: {en_note}\n\n"
                f"Commands:\n{cmds_preview}\n\n"
                f"{verify_note}\n{save_note}\n\n"
                "NO reboot/reload command will be sent automatically.",
            )
            if not ok:
                return

        try:
            self.settings_store.save(self._collect_settings())
        except OSError:
            pass

        self._stop_event.clear()
        self._populate_table(cfg.routers, len(cfg.commands))

        mode_label = "DUMMY_RUN" if cfg.mode == ExecutionMode.SIMULATED else cfg.mode.value
        auto_export = bool(self.auto_export_var.get())
        run_dir: Optional[Path] = None
        if auto_export:
            try:
                run_dir = ReportExporter.create_run_dir(Path(cfg.output_dir), mode_label)
            except OSError as exc:
                messagebox.showerror(
                    "Output Folder Error",
                    f"Could not create report folder:\n{cfg.output_dir}\n\n{exc}",
                )
                return
            self._last_run_dir = run_dir
            self._append_console("SYSTEM", "INFO", f"Logs & report folder: {run_dir}")

        if cfg.mode == ExecutionMode.DRY_RUN:
            badge, badge_bg = "DRY RUN", "#2E86C1"
            run_label = "DRY RUN"
        elif cfg.mode == ExecutionMode.SIMULATED:
            badge, badge_bg = "DUMMY RUN", "#7D3C98"
            run_label = "DUMMY RUN"
        else:
            badge, badge_bg = "LIVE RUNNING", "#1E8449"
            run_label = "LIVE"
        self._set_running_state(True, badge, badge_bg)
        self._append_console(
            "SYSTEM",
            "INFO",
            f"Starting {run_label} ({cfg.vendor_name}) on {len(cfg.routers)} router(s) with {cfg.max_workers} worker(s)...",
        )

        def worker() -> None:
            results: List[RouterResult] = []
            report_path: Optional[Path] = None
            try:
                runner = BatchUpgradeRunner(
                    cfg,
                    log_cb=lambda ip, lvl, msg: self._event_queue.put(("log", ip, lvl, msg)),
                    stop_event=self._stop_event,
                    update_cb=lambda res: self._event_queue.put(("update", res)),
                )
                results, report_path = runner.run_upgrades(
                    run_dir=run_dir,
                    auto_save_logs=auto_export,
                    export_excel=auto_export,
                )
            except Exception as exc:
                self._event_queue.put(("log", "SYSTEM", "ERROR", f"Upgrade batch crashed: {exc}"))
            finally:
                self._event_queue.put(("done", results, report_path, cfg.mode.value))

        self._worker_thread = threading.Thread(target=worker, daemon=True)
        self._worker_thread.start()

    def _stop_execution(self) -> None:
        if self._is_running:
            self._stop_event.set()
            self._append_console("SYSTEM", "WARN", "Stop requested — halting active router sessions safely...")
            self.status_badge_var.set("STOPPING")
            self.status_badge.configure(bg="#C0392B")

    def _export_excel_clicked(self) -> None:
        if not self._results:
            messagebox.showinfo("No Results", "Run a connectivity test or upgrade first.")
            return
        initial_dir = str(self._last_run_dir or Path(self.output_dir_var.get().strip() or str(self.base_dir / "reports")))
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = filedialog.asksaveasfilename(
            title="Export Upgrade Report",
            initialdir=initial_dir,
            initialfile=f"upgrade_report_{stamp}.xlsx",
            defaultextension=".xlsx",
            filetypes=[("Excel Workbook", "*.xlsx"), ("CSV File", "*.csv")],
        )
        if not path:
            return
        try:
            saved = ReportExporter.export_report(list(self._results.values()), Path(path))
        except OSError as exc:
            messagebox.showerror(
                "Export Failed",
                f"Could not save report:\n{exc}\n\nIf the file is open in Excel, close it and try again.",
            )
            return
        self._append_console("SYSTEM", "OK", f"Report exported: {saved}")
        messagebox.showinfo("Export Complete", f"Report saved to:\n{saved}")

    def _open_output_folder(self) -> None:
        target = self._last_run_dir or Path(self.output_dir_var.get().strip() or str(self.base_dir / "reports"))
        try:
            target.mkdir(parents=True, exist_ok=True)
            os.startfile(str(target))
        except OSError as exc:
            messagebox.showerror("Open Folder Failed", str(exc))

    # ------------------------------------------------------------------
    # Event queue polling & display updates
    # ------------------------------------------------------------------
    def _poll_events(self) -> None:
        import time as _t

        batched_console: List[Tuple[str, str, str, str]] = []
        processed = 0
        try:
            while processed < 150:
                event = self._event_queue.get_nowait()
                processed += 1
                kind = event[0]
                if kind == "log":
                    _, ip, level, msg = event
                    stamp = datetime.now().strftime("%H:%M:%S")
                    self._console_history.append((stamp, ip, level, msg))
                    selected = self.console_filter_var.get()
                    if selected in ("All Routers", ip) or ip == "SYSTEM":
                        batched_console.append((stamp, ip, level, msg))
                elif kind == "update":
                    _, res = event
                    self._update_row(res)
                elif kind == "done":
                    _, results, report_path, label = event
                    for res in results:
                        self._update_row(res)
                    elapsed_str = ""
                    if self._batch_start_time is not None:
                        elapsed_str = f" in {format_duration(_t.monotonic() - self._batch_start_time)}"
                    self._set_running_state(False, "IDLE", "#2E86C1")
                    if self._batch_start_time is not None:
                        self.elapsed_var.set(f"Elapsed: {format_duration(_t.monotonic() - self._batch_start_time)}")
                    if report_path:
                        stamp = datetime.now().strftime("%H:%M:%S")
                        entry = (stamp, "SYSTEM", "OK", f"Saved Excel report: {report_path}")
                        self._console_history.append(entry)
                        batched_console.append(entry)
                    stamp = datetime.now().strftime("%H:%M:%S")
                    entry = (stamp, "SYSTEM", "OK", f"Finished {label} batch ({len(results)} router(s)){elapsed_str}.")
                    self._console_history.append(entry)
                    batched_console.append(entry)
        except queue.Empty:
            pass

        if len(self._console_history) > self._max_console_history:
            self._console_history = self._console_history[-self._max_console_history:]

        if batched_console:
            self.console.configure(state="normal")
            for stamp, ip, level, message in batched_console:
                line = f"[{stamp}] [{ip:<15}] [{level:<5}] {message}\n"
                self.console.insert("end", line, level if level in ("INFO", "CMD", "OK", "WARN", "ERROR") else "INFO")
            self.console.see("end")
            self.console.configure(state="disabled")

        if self._is_running and self._batch_start_time is not None:
            self.elapsed_var.set(f"Elapsed: {format_duration(_t.monotonic() - self._batch_start_time)}")

        self._after_id = self.root.after(100, self._poll_events)

    def _update_row(self, res: RouterResult) -> None:
        self._results[res.ip] = res
        row_id = self._row_ids.get(res.ip)
        if not row_id:
            return
        slot7 = res.slot_results.get(7)
        slot8 = res.slot_results.get(8)
        if slot7:
            slot7_or_verify = slot7.nextstartup_version
        elif res.verify_output:
            first_line = res.verify_output.splitlines()[0].strip()
            slot7_or_verify = first_line[:38] + ("…" if len(first_line) > 38 else "")
        else:
            slot7_or_verify = ""
        slot8_next = slot8.nextstartup_version if slot8 else ""
        dur_text = format_duration(res.duration_seconds) if res.duration_seconds > 0 else ""
        dl_text = f"{res.downloads_completed}/{res.downloads_total}"
        if res.downloads_skipped > 0:
            dl_text += f" ({res.downloads_skipped} skip)"
        self.tree.item(
            row_id,
            values=(
                res.ip,
                res.hostname,
                res.vendor_name or DEFAULT_VENDOR_NAME,
                res.status.value,
                res.current_step,
                dl_text,
                dur_text,
                slot7_or_verify,
                slot8_next,
                res.config_saved,
                res.error_message,
            ),
            tags=(res.status.value,),
        )
        self._update_summary()

    def _update_summary(self) -> None:
        total = len(self._results)
        done = 0
        running = 0
        ok = 0
        failed = 0
        for res in self._results.values():
            if res.status == RouterStatus.RUNNING:
                running += 1
            elif res.status in (RouterStatus.SUCCESS, RouterStatus.DRY_RUN_OK, RouterStatus.REACHABLE):
                done += 1
                ok += 1
            elif res.status in (RouterStatus.FAILED, RouterStatus.UNREACHABLE):
                done += 1
                failed += 1
            elif res.status == RouterStatus.STOPPED:
                done += 1
        self.progress.configure(value=done, maximum=max(1, total))
        self.summary_var.set(f"Done: {done}/{total}  |  Success: {ok}  |  Failed: {failed}")
        self.kpi_total_var.set(f"Total: {total}")
        self.kpi_running_var.set(f"Running: {running}")
        self.kpi_success_var.set(f"Success: {ok}")
        self.kpi_failed_var.set(f"Failed: {failed}")
        self._update_load_failed_state()

    def _append_console(self, ip: str, level: str, message: str) -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        self._console_history.append((stamp, ip, level, message))
        selected = self.console_filter_var.get()
        if selected in ("All Routers", ip) or ip == "SYSTEM":
            self._write_console_line(stamp, ip, level, message)

    def _write_console_line(self, stamp: str, ip: str, level: str, message: str) -> None:
        line = f"[{stamp}] [{ip:<15}] [{level:<5}] {message}\n"
        self.console.configure(state="normal")
        self.console.insert("end", line, level if level in ("INFO", "CMD", "OK", "WARN", "ERROR") else "INFO")
        self.console.see("end")
        self.console.configure(state="disabled")

    def _refresh_console(self) -> None:
        selected = self.console_filter_var.get()
        self.console.configure(state="normal")
        self.console.delete("1.0", "end")
        for stamp, ip, level, message in self._console_history:
            if selected in ("All Routers", ip) or ip == "SYSTEM":
                line = f"[{stamp}] [{ip:<15}] [{level:<5}] {message}\n"
                self.console.insert("end", line, level if level in ("INFO", "CMD", "OK", "WARN", "ERROR") else "INFO")
        self.console.see("end")
        self.console.configure(state="disabled")

    def _clear_console(self) -> None:
        self._console_history.clear()
        self.console.configure(state="normal")
        self.console.delete("1.0", "end")
        self.console.configure(state="disabled")

    def _copy_console(self) -> None:
        text = self.console.get("1.0", "end").strip()
        if not text:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self._append_console("SYSTEM", "OK", "Copied console output to clipboard.")

    def _on_table_select(self, _event: tk.Event) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        values = self.tree.item(sel[0], "values")
        if values and values[0] in self._results:
            self.console_filter_var.set(values[0])
            self._refresh_console()

    def _on_table_double_click(self, _event: tk.Event) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        values = self.tree.item(sel[0], "values")
        if not values or values[0] not in self._results:
            return
        res = self._results[values[0]]
        raw_text = "".join(res.raw_cli_output).strip()
        if not raw_text:
            raw_text = "\n".join(res.transcript).strip() or "(No CLI output captured yet.)"

        win = tk.Toplevel(self.root)
        win.title(f"CLI Transcript — {res.hostname or res.ip} ({res.ip}) — {res.vendor_name}")
        win.geometry("940x620")
        win.minsize(640, 400)
        win.configure(bg="#0B1528")

        top = tk.Frame(win, bg="#0B1528", padx=12, pady=10)
        top.pack(fill="x")
        tk.Frame(win, bg="#00A8E8", height=2).pack(fill="x")
        tk.Label(
            top,
            text=f"Vendor: {res.vendor_name}  |  Router: {res.ip}  |  Hostname: {res.hostname or 'N/A'}  |  Status: {res.status.value}  |  Saved: {res.config_saved}",
            bg="#0B1528",
            fg="#E2E8F0",
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left")

        def copy_all() -> None:
            self.root.clipboard_clear()
            self.root.clipboard_append(raw_text)
            copy_btn.configure(text="Copied!")
            win.after(1500, lambda: copy_btn.configure(text="Copy Transcript") if copy_btn.winfo_exists() else None)

        copy_btn = ttk.Button(top, text="Copy Transcript", style="AccentSmall.TButton", command=copy_all)
        copy_btn.pack(side="right")

        viewer = scrolledtext.ScrolledText(
            win,
            bg="#0B1220",
            fg="#E2E8F0",
            font=("Consolas", 9),
            wrap="none",
            relief="flat",
        )
        viewer.pack(fill="both", expand=True, padx=10, pady=10)
        viewer.insert("1.0", raw_text)
        viewer.configure(state="disabled")

    def _animate_author_badge(self) -> None:
        fg_palette = ("#7DD3FC", "#BAE6FD", "#E0F2FE", "#FFFFFF", "#E0F2FE", "#BAE6FD", "#7DD3FC", "#38BDF8")
        border_palette = ("#2563EB", "#38BDF8", "#7DD3FC", "#BAE6FD", "#7DD3FC", "#38BDF8", "#2563EB", "#1D4ED8")
        try:
            idx = self._shimmer_idx % len(fg_palette)
            self.author_label.configure(fg=fg_palette[idx])
            self._author_badge_frame.configure(bg=border_palette[idx])
            self._shimmer_idx = (idx + 1) % len(fg_palette)
            self._shimmer_after_id = self.root.after(140, self._animate_author_badge)
        except tk.TclError:
            self._shimmer_after_id = None

    def _on_close(self) -> None:
        if self._is_running:
            if not messagebox.askyesno("Exit Confirmation", "An upgrade job is still running. Stop and exit?"):
                return
            self._stop_event.set()
        if self._shimmer_after_id is not None:
            try:
                self.root.after_cancel(self._shimmer_after_id)
            except tk.TclError:
                pass
            self._shimmer_after_id = None
        if self._after_id is not None:
            try:
                self.root.after_cancel(self._after_id)
            except tk.TclError:
                pass
            self._after_id = None
        self.root.destroy()


class VendorDialog(tk.Toplevel):
    """Modal dialog for adding or editing a vendor OS upgrade profile."""

    def __init__(
        self,
        parent: tk.Misc,
        mode: str = "add",
        profile: Optional[VendorProfile] = None,
        existing_names: Optional[set] = None,
    ) -> None:
        super().__init__(parent)
        self.result: Optional[VendorProfile] = None
        self._mode = mode
        self._orig_profile = profile
        self._existing_names = existing_names or set()

        self.title("Add Vendor Profile" if mode == "add" else f"Edit Vendor — {profile.name if profile else ''}")
        self.geometry("640x510")
        self.minsize(560, 450)
        self.configure(bg="#F1F5F9")
        self.transient(parent)
        self.grab_set()

        dlg_hdr = tk.Frame(self, bg="#0B1528", padx=14, pady=10)
        dlg_hdr.pack(fill="x")
        tk.Frame(self, bg="#00A8E8", height=2).pack(fill="x")
        tk.Label(
            dlg_hdr,
            text="Add New Vendor OS Profile" if mode == "add" else f"Edit Vendor Profile — {profile.name if profile else ''}",
            bg="#0B1528",
            fg="#FFFFFF",
            font=("Segoe UI", 11, "bold"),
        ).pack(anchor="w")
        tk.Label(
            dlg_hdr,
            text="Configure vendor name, OS upgrade commands, and CLI behavior",
            bg="#0B1528",
            fg="#7DD3FC",
            font=("Segoe UI", 8),
        ).pack(anchor="w", pady=(1, 0))

        is_builtin = bool(profile and profile.builtin)
        self._name_var = tk.StringVar(value=profile.name if profile else "")
        self._port_var = tk.StringVar(value=str(profile.port if profile else 23))
        self._use_enable_var = tk.BooleanVar(value=profile.use_enable if profile else True)
        self._enable_cmd_var = tk.StringVar(value=profile.enable_command if profile else "enable")
        self._run_save_var = tk.BooleanVar(value=profile.run_save_command if profile else True)
        self._save_cmd_var = tk.StringVar(value=profile.save_command if profile else "write")
        self._verify_var = tk.BooleanVar(value=profile.verify_startup if profile else True)
        self._verify_cmd_var = tk.StringVar(value=profile.verify_command if profile else "")
        self._success_pat_var = tk.StringVar(value=profile.success_pattern if profile else "")

        body = ttk.Frame(self, padding=12)
        body.pack(fill="both", expand=True)

        name_row = ttk.Frame(body)
        name_row.pack(fill="x", pady=(0, 8))
        ttk.Label(name_row, text="Vendor Name:", font=("Segoe UI", 9, "bold")).pack(side="left")
        name_entry = ttk.Entry(name_row, textvariable=self._name_var)
        name_entry.pack(side="left", fill="x", expand=True, padx=(8, 0))
        if is_builtin:
            name_entry.configure(state="disabled")
        else:
            name_entry.focus_set()

        ttk.Label(body, text="OS Upgrade Command(s) (one per line):", font=("Segoe UI", 9, "bold")).pack(anchor="w")
        self._cmds_text = scrolledtext.ScrolledText(
            body,
            height=6,
            font=("Consolas", 9),
            bg="#F8FAFC",
            fg="#0F172A",
            wrap="none",
            relief="solid",
            borderwidth=1,
        )
        self._cmds_text.pack(fill="both", expand=True, pady=(4, 10))
        if profile and profile.commands:
            self._cmds_text.insert("1.0", "\n".join(profile.commands))

        opts = ttk.LabelFrame(body, text=" CLI Options ", padding=8)
        opts.pack(fill="x", pady=(0, 10))

        r1 = ttk.Frame(opts)
        r1.pack(fill="x", pady=2)
        ttk.Checkbutton(r1, text="Use Enable Mode / Password", variable=self._use_enable_var).pack(side="left")
        ttk.Label(r1, text="Enable Cmd:").pack(side="left", padx=(12, 4))
        ttk.Entry(r1, textvariable=self._enable_cmd_var, width=12).pack(side="left", padx=(0, 12))
        ttk.Label(r1, text="Port:").pack(side="left")
        ttk.Entry(r1, textvariable=self._port_var, width=6).pack(side="left", padx=(4, 0))

        r2 = ttk.Frame(opts)
        r2.pack(fill="x", pady=2)
        ttk.Checkbutton(r2, text="Save Config:", variable=self._run_save_var).pack(side="left")
        ttk.Entry(r2, textvariable=self._save_cmd_var, width=16).pack(side="left", padx=(6, 14))
        ttk.Checkbutton(r2, text="Verify Cmd:", variable=self._verify_var).pack(side="left")
        ttk.Entry(r2, textvariable=self._verify_cmd_var, width=18).pack(side="left", padx=(6, 0))

        r3 = ttk.Frame(opts)
        r3.pack(fill="x", pady=(4, 0))
        ttk.Label(r3, text="Success Match (optional regex/text):").pack(side="left")
        ttk.Entry(r3, textvariable=self._success_pat_var).pack(side="left", fill="x", expand=True, padx=(6, 0))

        btns = ttk.Frame(body)
        btns.pack(fill="x")
        ttk.Button(btns, text="Cancel", style="Action.TButton", command=self.destroy).pack(side="right")
        ttk.Button(btns, text="Save Vendor", style="Primary.TButton", command=self._on_save).pack(side="right", padx=(0, 8))

    def _on_save(self) -> None:
        name = self._name_var.get().strip()
        if not name:
            messagebox.showwarning("Vendor Name Required", "Please enter a vendor name.", parent=self)
            return
        if name.lower() in self._existing_names:
            messagebox.showwarning("Duplicate Vendor", f"A vendor named '{name}' already exists.", parent=self)
            return
        try:
            port = int(self._port_var.get().strip())
            if not (1 <= port <= 65535):
                raise ValueError
        except ValueError:
            messagebox.showerror("Invalid Port", "Telnet port must be between 1 and 65535.", parent=self)
            return

        raw_lines = [ln.rstrip() for ln in self._cmds_text.get("1.0", "end").splitlines() if ln.strip()]
        active_cmds = parse_commands("\n".join(raw_lines))
        enable_cmd = self._enable_cmd_var.get().strip()
        save_cmd = self._save_cmd_var.get().strip()
        verify_cmd = self._verify_cmd_var.get().strip()

        to_check = list(active_cmds)
        if self._use_enable_var.get() and enable_cmd:
            to_check.append(enable_cmd)
        if self._run_save_var.get() and save_cmd:
            to_check.append(save_cmd)
        if self._verify_var.get() and verify_cmd:
            to_check.append(verify_cmd)
        dangerous = has_dangerous_reboot_command(to_check)
        if dangerous:
            messagebox.showerror(
                "Blocked Command",
                f"Reboot/reload/reset commands are blocked for safety:\n\n{dangerous}",
                parent=self,
            )
            return

        is_builtin = bool(self._orig_profile and self._orig_profile.builtin)
        self.result = VendorProfile(
            name=self._orig_profile.name if is_builtin else name,
            commands=raw_lines,
            port=port,
            use_enable=bool(self._use_enable_var.get()),
            enable_command=enable_cmd,
            verify_startup=bool(self._verify_var.get()),
            verify_command=verify_cmd,
            skip_if_already_upgraded=self._orig_profile.skip_if_already_upgraded if self._orig_profile else False,
            run_save_command=bool(self._run_save_var.get()),
            save_command=save_cmd,
            require_strict_success=True if is_builtin else False,
            success_pattern=self._success_pat_var.get().strip(),
            builtin=is_builtin,
        )
        self.destroy()


def _run_self_test(report_file: Optional[str]) -> int:
    import json
    import tempfile
    import traceback
    import openpyxl
    from storage import OPENPYXL_AVAILABLE

    lines: List[str] = []
    try:
        # 1. Headless Tkinter GUI init + widget smoke check + author signature + single Dummy Run mode check
        root = tk.Tk()
        root.withdraw()
        app = RouterUpgraderApp(root)
        root.update_idletasks()
        assert app.root.title().startswith(APP_NAME), f"Unexpected title: {app.root.title()}"
        assert app._logo_photo is not None, "RailTel header logo failed to load"
        author_text = app.author_label.cget("text")
        assert author_text == "By Nitesh", f"Unexpected author label: {author_text}"
        for attr in (
            "start_btn",
            "test_conn_btn",
            "stop_btn",
            "load_failed_btn",
            "tree",
            "console",
            "vendor_combo",
            "add_vendor_btn",
            "use_enable_chk",
            "enable_pwd_entry",
            "enable_cmd_entry",
            "verify_cmd_entry",
        ):
            assert hasattr(app, attr), f"Missing GUI widget: {attr}"

        mode_labels = [rb.cget("text") for rb in app._mode_radiobuttons]
        assert mode_labels == ["Dummy Run", "Live Upgrade"], f"Unexpected mode options: {mode_labels}"

        # Verify Enable Password checkbox disables/enables enable fields
        app.use_enable_var.set(False)
        app._on_use_enable_toggle()
        assert str(app.enable_pwd_entry.cget("state")) == "disabled"
        assert str(app.enable_cmd_entry.cget("state")) == "disabled"
        app.use_enable_var.set(True)
        app._on_use_enable_toggle()
        assert str(app.enable_pwd_entry.cget("state")) == "normal"
        assert str(app.enable_cmd_entry.cget("state")) == "normal"
        app._on_close()

        # 2. Dangerous command guard (chained commands & save_command)
        assert has_dangerous_reboot_command(["download system ftp 1.1.1.1 u p slot 8 a.bin; reboot"]) is not None
        assert has_dangerous_reboot_command(["write && reload"]) is not None

        # 3. Full SIMULATED end-to-end upgrade over real local Telnet + log + Excel + CSV + portable settings
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            # Portable settings fallback check
            bad_settings = tmp_path / "bad_settings.json"
            bad_settings.write_text(
                json.dumps({"output_dir": "Z:\\__nonexistent_drive__\\reports"}),
                encoding="utf-8",
            )
            loaded = SettingsStore(bad_settings).load()
            assert Path(loaded["output_dir"]).resolve() == (tmp_path / "reports").resolve()

            cfg = UpgradeConfig(
                routers=["10.20.30.40"],
                login_id="sim.engineer",
                login_password="SelfTestLogin!1",
                enable_password="SelfTestEnable!2",
                commands=list(DEFAULT_COMMANDS),
                port=23,
                enable_command="EN",
                verify_startup=True,
                run_save_command=True,
                save_command="write",
                connect_timeout=5.0,
                command_timeout=5.0,
                download_idle_timeout=10.0,
                download_max_timeout=30.0,
                max_workers=1,
                skip_if_already_upgraded=True,
                stagger_delay=0.0,
                download_retries=0,
                mode=ExecutionMode.SIMULATED,
                output_dir=str(tmp_path),
            )
            # Verify dangerous save_command is blocked at engine level
            bad_cfg = UpgradeConfig(
                routers=["10.20.30.40"],
                commands=list(DEFAULT_COMMANDS),
                save_command="write; reboot",
                mode=ExecutionMode.DRY_RUN,
            )
            blocked_res = BatchUpgradeRunner(bad_cfg, lambda *_: None, threading.Event()).run_upgrades(
                run_dir=None, auto_save_logs=False, export_excel=False
            )[0][0]
            assert blocked_res.status == RouterStatus.FAILED
            assert "blocked" in blocked_res.error_message.lower()

            run_dir = ReportExporter.create_run_dir(tmp_path, "SIMULATED")
            runner = BatchUpgradeRunner(cfg, lambda *_: None, threading.Event())
            results, report_path = runner.run_upgrades(run_dir=run_dir, auto_save_logs=True, export_excel=True)

            assert len(results) == 1
            res = results[0]
            assert res.status == RouterStatus.SUCCESS, f"Unexpected status: {res.status} ({res.error_message})"
            assert res.slot_results[7].nextstartup_version == "10.4.83_20260610"
            assert res.slot_results[8].nextstartup_version == "10.4.83_20260610"
            assert res.config_saved == "Yes"
            assert OPENPYXL_AVAILABLE is True
            assert report_path is not None and report_path.suffix == ".xlsx" and report_path.exists()

            wb = openpyxl.load_workbook(report_path)
            ws = wb.active
            assert ws.cell(row=2, column=3).value == "SUCCESS"

            # Verify real CSV export (text header, not zip 'PK' bytes)
            csv_path = ReportExporter.export_report(results, run_dir / "upgrade_report.csv")
            csv_bytes = csv_path.read_bytes()
            assert csv_bytes.startswith(b"IP Address,"), f"CSV export is invalid: {csv_bytes[:20]!r}"

            log_text = Path(res.log_file).read_text(encoding="utf-8")
            assert "RAW ROUTER CLI TRANSCRIPT" in log_text
            assert "SelfTestLogin!1" not in log_text
            assert "SelfTestEnable!2" not in log_text

            # 4. Custom vendor + blank passwords + use_enable=False simulated end-to-end check
            custom_cfg = UpgradeConfig(
                routers=["10.20.30.41"],
                login_id="noc",
                login_password="",
                enable_password="",
                commands=["copy ftp://192.168.1.100/ios.bin flash:"],
                port=23,
                use_enable=False,
                enable_command="",
                verify_startup=True,
                verify_command="show version",
                run_save_command=True,
                save_command="write memory",
                connect_timeout=5.0,
                command_timeout=5.0,
                download_idle_timeout=10.0,
                download_max_timeout=30.0,
                max_workers=1,
                skip_if_already_upgraded=False,
                stagger_delay=0.0,
                download_retries=0,
                mode=ExecutionMode.SIMULATED,
                output_dir=str(tmp_path),
                vendor_name="Cisco IOS",
                require_strict_success=False,
            )
            custom_dir = ReportExporter.create_run_dir(tmp_path, "DUMMY_RUN")
            c_results, c_report = BatchUpgradeRunner(custom_cfg, lambda *_: None, threading.Event()).run_upgrades(
                run_dir=custom_dir, auto_save_logs=True, export_excel=True
            )
            assert len(c_results) == 1
            cres = c_results[0]
            assert cres.status == RouterStatus.SUCCESS, f"Custom vendor failed: {cres.error_message}"
            assert cres.vendor_name == "Cisco IOS"
            assert cres.config_saved == "Yes"
            assert "12.4.5-sim" in cres.verify_output
            assert c_report is not None and c_report.exists()
            c_wb = openpyxl.load_workbook(c_report)
            c_ws = c_wb.active
            c_headers = [cell.value for cell in c_ws[1]]
            assert c_headers[-1] == "Vendor"
            assert c_ws.cell(row=2, column=len(c_headers)).value == "Cisco IOS"

            lines.extend(
                [
                    "EXE_SELF_TEST_OK",
                    f"app_name={APP_NAME}",
                    f"version={APP_VERSION}",
                    f"frozen={bool(getattr(sys, 'frozen', False))}",
                    f"logo_loaded={True}",
                    f"openpyxl={OPENPYXL_AVAILABLE}",
                    f"hostname={res.hostname}",
                    f"slot7_next={res.slot_results[7].nextstartup_version}",
                    f"slot8_next={res.slot_results[8].nextstartup_version}",
                    f"config_saved={res.config_saved}",
                    f"excel_verified={report_path.name}",
                    f"csv_verified={csv_path.name}",
                    "portable_settings_ok=True",
                    "dangerous_cmd_guard_ok=True",
                    "gui_widgets_ok=True",
                    f"mode_options={','.join(mode_labels)}",
                    "custom_vendor_ok=True",
                    f"author={author_text}",
                ]
            )
        if report_file:
            Path(report_file).write_text("\n".join(lines) + "\n", encoding="utf-8")
        return 0
    except Exception:
        err = traceback.format_exc()
        if report_file:
            Path(report_file).write_text("EXE_SELF_TEST_FAILED\n" + err, encoding="utf-8")
        return 1


def main() -> None:
    if "--version" in sys.argv:
        if sys.stdout is not None:
            print(f"{APP_NAME} v{APP_VERSION}")
        sys.exit(0)
    if "--self-test" in sys.argv:
        idx = sys.argv.index("--self-test")
        report_file = sys.argv[idx + 1] if idx + 1 < len(sys.argv) else None
        sys.exit(_run_self_test(report_file))
    root = tk.Tk()
    RouterUpgraderApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()

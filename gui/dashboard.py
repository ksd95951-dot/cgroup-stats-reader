#!/usr/bin/env python3
import argparse
import json
import os
import subprocess
import threading
import time
import tkinter as tk
from tkinter import ttk

DEFAULT_BINARY = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "cgroup_reader")
)
if os.name == "nt" and not os.path.exists(DEFAULT_BINARY) and os.path.exists(DEFAULT_BINARY + ".exe"):
    DEFAULT_BINARY += ".exe"


def format_bytes(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    val = float(num_bytes)
    for unit in ["B", "KiB", "MiB", "GiB", "TiB"]:
        if val < 1024.0:
            return f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{val:.2f} PiB"


def format_duration_usec(usec: int) -> str:
    sec = usec / 1_000_000.0
    if sec < 60.0:
        return f"{sec:.2f}s"
    if sec < 3600.0:
        mins = int(sec // 60)
        rem = sec - mins * 60
        return f"{mins}m {rem:05.2f}s"
    total = usec // 1_000_000
    hours = total // 3600
    mins = (total % 3600) // 60
    secs = total % 60
    return f"{hours}h {mins:02d}m {secs:02d}s"


class CgroupMonitorApp:
    def __init__(self, root: tk.Tk, binary_path: str, cgroup_root: str | None = None):
        self.root = root
        self.binary_path = binary_path
        self.cgroup_root = cgroup_root
        self.root.title("Cgroup v2 Stats Reader - Systems Programming #79")
        self.root.geometry("960x660")

        self.current_path = "/"
        self.nav_generation = 0
        self.prev_cpu_usec: int | None = None
        self.prev_time: float | None = None
        self.auto_refresh = True
        self.refresh_interval = 1.5
        self.wake_event = threading.Event()
        self.closing = False

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._build_ui()
        self._start_polling()

    def _on_close(self):
        self.closing = True
        self.wake_event.set()
        self.root.destroy()

    def _build_ui(self):
        bg_dark = "#12161f"
        card_bg = "#1b2230"
        accent = "#3b82f6"
        fg_text = "#f1f5f9"
        fg_muted = "#94a3b8"

        self.root.configure(bg=bg_dark)

        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(
            "Cpu.Horizontal.TProgressbar",
            troughcolor="#0f172a",
            background="#38bdf8",
            bordercolor="#0f172a",
            lightcolor="#38bdf8",
            darkcolor="#38bdf8",
        )
        style.configure(
            "Mem.Horizontal.TProgressbar",
            troughcolor="#0f172a",
            background="#a78bfa",
            bordercolor="#0f172a",
            lightcolor="#a78bfa",
            darkcolor="#a78bfa",
        )

        # Header Frame
        header = tk.Frame(self.root, bg=card_bg, pady=12, padx=16)
        header.pack(fill="x", padx=12, pady=(12, 6))

        tk.Label(
            header,
            text="CGROUP v2 RESOURCE MONITOR",
            font=("Segoe UI", 14, "bold"),
            bg=card_bg,
            fg=fg_text,
        ).pack(side="left")

        self.status_lbl = tk.Label(
            header,
            text="Status: Ready",
            font=("Segoe UI", 10),
            bg=card_bg,
            fg="#34d399",
        )
        self.status_lbl.pack(side="right")

        # Navigation & Controls Bar
        nav = tk.Frame(self.root, bg=card_bg, pady=10, padx=16)
        nav.pack(fill="x", padx=12, pady=6)

        tk.Label(
            nav,
            text="Cgroup Path:",
            font=("Segoe UI", 10, "bold"),
            bg=card_bg,
            fg=fg_muted,
        ).pack(side="left", padx=(0, 8))

        self.path_var = tk.StringVar(value="/")
        self.path_entry = tk.Entry(
            nav,
            textvariable=self.path_var,
            font=("Consolas", 11),
            bg="#0f172a",
            fg=fg_text,
            insertbackground=fg_text,
            relief="flat",
            width=36,
        )
        self.path_entry.pack(side="left", padx=4, ipady=4)
        self.path_entry.bind("<Return>", lambda _e: self.navigate_to(self.path_var.get()))

        tk.Button(
            nav,
            text="Inspect",
            command=lambda: self.navigate_to(self.path_var.get()),
            bg=accent,
            fg="white",
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            padx=12,
            pady=4,
        ).pack(side="left", padx=4)

        tk.Button(
            nav,
            text="Up (..)",
            command=self.navigate_up,
            bg="#334155",
            fg="white",
            font=("Segoe UI", 9),
            relief="flat",
            padx=10,
            pady=4,
        ).pack(side="left", padx=4)

        self.ctrl_lbl = tk.Label(
            nav,
            text="Controllers: -",
            font=("Consolas", 9),
            bg=card_bg,
            fg=fg_muted,
        )
        self.ctrl_lbl.pack(side="left", padx=12)

        self.toggle_btn = tk.Button(
            nav,
            text="Pause Live",
            command=self.toggle_refresh,
            bg="#059669",
            fg="white",
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            padx=12,
            pady=4,
        )
        self.toggle_btn.pack(side="right", padx=4)

        # Main Split Area
        body = tk.Frame(self.root, bg=bg_dark)
        body.pack(fill="both", expand=True, padx=12, pady=6)

        # Left Panel: Sub-cgroups Explorer
        left_panel = tk.Frame(body, bg=card_bg, width=290, padx=12, pady=12)
        left_panel.pack(side="left", fill="y", padx=(0, 8))
        left_panel.pack_propagate(False)

        tk.Label(
            left_panel,
            text="SUB-CGROUPS (Double-Click)",
            font=("Segoe UI", 9, "bold"),
            bg=card_bg,
            fg=fg_muted,
        ).pack(anchor="w", pady=(0, 8))

        self.subgroup_list = tk.Listbox(
            left_panel,
            bg="#0f172a",
            fg=fg_text,
            font=("Consolas", 10),
            selectbackground=accent,
            relief="flat",
            borderwidth=0,
        )
        self.subgroup_list.pack(fill="both", expand=True)
        self.subgroup_list.bind("<Double-Button-1>", self._on_subgroup_select)

        # Right Panel: Metrics Cards
        right_panel = tk.Frame(body, bg=bg_dark)
        right_panel.pack(side="right", fill="both", expand=True)

        # CPU Card
        self.cpu_card = self._create_metric_card(right_panel, "CPU UTILIZATION (cpu.stat / cpu.max)")
        self.cpu_val_lbl = tk.Label(
            self.cpu_card, text="0.00 %", font=("Segoe UI", 20, "bold"), bg=card_bg, fg="#38bdf8"
        )
        self.cpu_val_lbl.pack(anchor="w")
        self.cpu_detail_lbl = tk.Label(
            self.cpu_card,
            text="Total: 0.00s | User: 0 usec | System: 0 usec",
            font=("Consolas", 9),
            bg=card_bg,
            fg=fg_muted,
        )
        self.cpu_detail_lbl.pack(anchor="w", pady=(4, 2))
        self.cpu_quota_lbl = tk.Label(
            self.cpu_card,
            text="Quota: Unlimited | Throttled: 0x",
            font=("Consolas", 9),
            bg=card_bg,
            fg=fg_muted,
        )
        self.cpu_quota_lbl.pack(anchor="w", pady=(0, 6))
        self.cpu_bar = ttk.Progressbar(
            self.cpu_card,
            orient="horizontal",
            mode="determinate",
            maximum=100,
            style="Cpu.Horizontal.TProgressbar",
        )
        self.cpu_bar.pack(fill="x")

        # Memory Card
        self.mem_card = self._create_metric_card(right_panel, "MEMORY USAGE (memory.current / memory.max)")
        self.mem_val_lbl = tk.Label(
            self.mem_card,
            text="0 B / Unlimited",
            font=("Segoe UI", 18, "bold"),
            bg=card_bg,
            fg="#a78bfa",
        )
        self.mem_val_lbl.pack(anchor="w")
        self.mem_detail_lbl = tk.Label(
            self.mem_card,
            text="Raw Bytes: 0 | Limit: Unlimited",
            font=("Consolas", 9),
            bg=card_bg,
            fg=fg_muted,
        )
        self.mem_detail_lbl.pack(anchor="w", pady=(4, 2))
        self.mem_breakdown_lbl = tk.Label(
            self.mem_card,
            text="Breakdown: N/A",
            font=("Consolas", 9),
            bg=card_bg,
            fg=fg_muted,
        )
        self.mem_breakdown_lbl.pack(anchor="w", pady=(0, 6))
        self.mem_bar = ttk.Progressbar(
            self.mem_card,
            orient="horizontal",
            mode="determinate",
            maximum=100,
            style="Mem.Horizontal.TProgressbar",
        )
        self.mem_bar.pack(fill="x")

        # PIDs & Pressure Card
        self.pids_card = self._create_metric_card(
            right_panel, "ACTIVE TASKS & PRESSURE (pids.* / cgroup.procs / *.pressure)"
        )
        self.pids_val_lbl = tk.Label(
            self.pids_card, text="0 Active Tasks", font=("Segoe UI", 18, "bold"), bg=card_bg, fg="#fbbf24"
        )
        self.pids_val_lbl.pack(anchor="w")
        self.pids_detail_lbl = tk.Label(
            self.pids_card,
            text="Max PID Limit: Unlimited",
            font=("Consolas", 9),
            bg=card_bg,
            fg=fg_muted,
        )
        self.pids_detail_lbl.pack(anchor="w", pady=(4, 0))

    def _create_metric_card(self, parent, title: str):
        card = tk.Frame(parent, bg="#1b2230", padx=16, pady=13)
        card.pack(fill="x", pady=(0, 10))
        tk.Label(card, text=title, font=("Segoe UI", 9, "bold"), bg="#1b2230", fg="#94a3b8").pack(
            anchor="w", pady=(0, 6)
        )
        return card

    def navigate_to(self, new_path: str):
        clean = new_path.strip() or "/"
        if not clean.startswith("/"):
            clean = "/" + clean
        if len(clean) > 1:
            clean = clean.rstrip("/")
        self.current_path = clean
        self.nav_generation += 1
        self.path_var.set(self.current_path)
        self.prev_cpu_usec = None
        self.prev_time = None
        self.wake_event.set()

    def navigate_up(self):
        if self.current_path == "/":
            return
        parent = os.path.dirname(self.current_path.rstrip("/"))
        self.navigate_to(parent if parent else "/")

    def _on_subgroup_select(self, _event):
        sel = self.subgroup_list.curselection()
        if not sel:
            return
        child = self.subgroup_list.get(sel[0])
        base = "" if self.current_path == "/" else self.current_path.rstrip("/")
        self.navigate_to(f"{base}/{child}")

    def toggle_refresh(self):
        self.auto_refresh = not self.auto_refresh
        if self.auto_refresh:
            self.toggle_btn.config(text="Pause Live", bg="#059669")
            self.status_lbl.config(text="Status: Live Monitoring", fg="#34d399")
            self.wake_event.set()
        else:
            self.toggle_btn.config(text="Resume Live", bg="#d97706")
            self.status_lbl.config(text="Status: Paused", fg="#fbbf24")

    def _start_polling(self):
        def worker():
            force_next = True
            while not self.closing:
                if self.auto_refresh or force_next:
                    force_next = False
                    self._poll_once()
                woke_early = self.wake_event.wait(self.refresh_interval)
                if woke_early:
                    self.wake_event.clear()
                    force_next = True

        t = threading.Thread(target=worker, daemon=True)
        t.start()

    def _poll_once(self):
        gen = self.nav_generation
        requested_path = self.current_path

        if not os.path.exists(self.binary_path):
            self.root.after(
                0,
                lambda: self.status_lbl.config(
                    text="Error: C binary not compiled! Run 'make' first.", fg="#f87171"
                ),
            )
            return

        cmd = [self.binary_path, "-p", requested_path, "-j"]
        if self.cgroup_root:
            cmd.extend(["-r", self.cgroup_root])

        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=3)
            sample_time = time.monotonic()
            raw_out = proc.stdout.strip()
            if not raw_out:
                raise RuntimeError(proc.stderr.strip() or f"Exit code {proc.returncode}")
            data = json.loads(raw_out)
            self.root.after(0, self._apply_result, gen, requested_path, data, sample_time)
        except Exception as exc:
            err_msg = str(exc)
            self.root.after(
                0,
                lambda: self.status_lbl.config(text=f"Backend Error: {err_msg}", fg="#f87171"),
            )

    def _apply_result(self, gen: int, requested_path: str, data: dict, sample_time: float):
        if self.closing or gen != self.nav_generation or requested_path != self.current_path:
            return

        if not data.get("valid", False):
            err = data.get("error", "Unknown error")
            self.status_lbl.config(text=f"Error: {err}", fg="#f87171")
            return

        self.status_lbl.config(text=f"Connected: {data.get('name', '/')}", fg="#34d399")
        ctrls = data.get("controllers", "").strip()
        self.ctrl_lbl.config(text=f"Controllers: {ctrls if ctrls else 'none'}")

        # Update CPU
        cpu = data["cpu"]
        if cpu.get("available", True):
            cpu_pct = 0.0
            if self.prev_cpu_usec is not None and self.prev_time is not None:
                dt = sample_time - self.prev_time
                if dt > 0.0 and cpu["usage_usec"] >= self.prev_cpu_usec:
                    cpu_pct = ((cpu["usage_usec"] - self.prev_cpu_usec) / (dt * 1_000_000.0)) * 100.0
            self.prev_cpu_usec = cpu["usage_usec"]
            self.prev_time = sample_time

            self.cpu_val_lbl.config(text=f"{cpu_pct:.2f} %")
            self.cpu_bar["value"] = min(cpu_pct, 100.0)
            dur_str = format_duration_usec(cpu["usage_usec"])
            self.cpu_detail_lbl.config(
                text=f"Total: {dur_str} ({cpu['usage_usec']:,} usec) | "
                f"User: {cpu['user_usec']:,} usec | Sys: {cpu['system_usec']:,} usec"
            )

            if cpu.get("quota_unlimited", True):
                quota_str = "Unlimited"
            else:
                period = max(cpu.get("period_usec", 100000), 1)
                cores = cpu.get("quota_usec", 0) / period
                quota_str = f"{cores:.2f} cores"
            throt = cpu.get("nr_throttled", 0)
            throt_usec = cpu.get("throttled_usec", 0)
            self.cpu_quota_lbl.config(
                text=f"Quota: {quota_str} | Throttled: {throt:,}x ({throt_usec:,} usec)"
            )
        else:
            self.cpu_val_lbl.config(text="N/A")
            self.cpu_bar["value"] = 0.0
            self.cpu_detail_lbl.config(text="cpu.stat not exposed on this cgroup")
            self.cpu_quota_lbl.config(text="Quota: N/A")

        # Update Memory
        mem = data["memory"]
        if mem.get("available", True):
            curr_str = format_bytes(mem["current_bytes"])
            if mem["unlimited"]:
                max_str = "Unlimited"
                mem_pct = 0.0
                pct_label = "unbounded"
            else:
                max_str = format_bytes(mem["max_bytes"])
                mem_pct = mem["percent"]
                pct_label = f"{mem_pct:.1f}%"

            self.mem_val_lbl.config(text=f"{curr_str} / {max_str}")
            self.mem_bar["value"] = min(mem_pct, 100.0)
            self.mem_detail_lbl.config(
                text=f"Raw Bytes: {mem['current_bytes']:,} | Limit: {max_str} ({pct_label})"
            )
        else:
            self.mem_val_lbl.config(text="N/A (Root / Inactive Controller)")
            self.mem_bar["value"] = 0.0
            self.mem_detail_lbl.config(
                text="memory.current is not exposed on root cgroup (/)"
            )

        if mem.get("stat_available", False):
            anon_s = format_bytes(mem.get("anon_bytes", 0))
            file_s = format_bytes(mem.get("file_bytes", 0))
            kern_s = format_bytes(mem.get("kernel_bytes", 0))
            oom_k = mem.get("oom_kills", 0)
            self.mem_breakdown_lbl.config(
                text=f"Anon: {anon_s} | File Cache: {file_s} | Kernel: {kern_s} | OOM Kills: {oom_k}"
            )
        else:
            self.mem_breakdown_lbl.config(text="Breakdown: memory.stat unavailable")

        # Update PIDs & Pressure
        pids = data["pids"]
        psi = data.get("pressure", {})
        psi_suffix = ""
        if psi.get("available", False):
            psi_suffix = (
                f" | PSI 10s: CPU {psi.get('cpu_some_avg10', 0.0):.2f}%, "
                f"Mem {psi.get('mem_some_avg10', 0.0):.2f}%"
            )

        if pids.get("available", True):
            max_pids = "Unlimited" if pids["unlimited"] else str(pids["max"])
            self.pids_val_lbl.config(text=f"{pids['current']} Active Tasks")
            self.pids_detail_lbl.config(text=f"Max PID Limit: {max_pids}{psi_suffix}")
        elif pids.get("procs_fallback", False):
            self.pids_val_lbl.config(text=f"{pids['current']} Root Tasks (cgroup.procs)")
            self.pids_detail_lbl.config(
                text=f"pids.* not exposed on root (/){psi_suffix}"
            )
        else:
            self.pids_val_lbl.config(text="N/A")
            self.pids_detail_lbl.config(text=f"pids controller inactive{psi_suffix}")

        # Update Subgroups List only if changed
        new_subs = data.get("subgroups", [])
        current_items = list(self.subgroup_list.get(0, tk.END))
        if current_items != new_subs:
            self.subgroup_list.delete(0, tk.END)
            for sub in new_subs:
                self.subgroup_list.insert(tk.END, sub)


def main():
    parser = argparse.ArgumentParser(description="Cgroup v2 GUI Resource Monitor")
    parser.add_argument(
        "-r",
        "--root",
        default=os.environ.get("CGROUP_ROOT"),
        help="Custom cgroup v2 mount root (default: /sys/fs/cgroup)",
    )
    parser.add_argument(
        "-b",
        "--binary",
        default=DEFAULT_BINARY,
        help="Path to compiled cgroup_reader binary",
    )
    args = parser.parse_args()

    tk_root = tk.Tk()
    CgroupMonitorApp(tk_root, binary_path=args.binary, cgroup_root=args.root)
    tk_root.mainloop()


if __name__ == "__main__":
    main()

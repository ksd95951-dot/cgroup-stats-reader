#!/usr/bin/env python3
import os
import json
import subprocess
import threading
import time
import tkinter as tk
from tkinter import ttk, messagebox

# Try CustomTkinter for modern dark UI, fallback cleanly to standard Tkinter if unavailable
try:
    import customtkinter as ctk
    HAS_CTK = True
except ImportError:
    HAS_CTK = False

BINARY_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "cgroup_reader"))

def format_bytes(num_bytes: int) -> str:
    val = float(num_bytes)
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if val < 1024.0:
            return f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{val:.2f} PB"

class CgroupMonitorApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Cgroup v2 Stats Reader - Systems Programming #79")
        self.root.geometry("920x620")
        
        self.current_path = "/"
        self.prev_cpu_usec = None
        self.prev_time = None
        self.auto_refresh = True
        self.refresh_interval = 1.5

        self._build_ui()
        self._start_polling()

    def _build_ui(self):
        if HAS_CTK:
            ctk.set_appearance_mode("dark")
            ctk.set_default_color_theme("blue")

        bg_dark = "#12161f"
        card_bg = "#1b2230"
        accent = "#3b82f6"
        fg_text = "#f1f5f9"
        fg_muted = "#94a3b8"

        self.root.configure(bg=bg_dark)

        # Header Frame
        header = tk.Frame(self.root, bg=card_bg, pady=12, padx=16)
        header.pack(fill="x", padx=12, pady=(12, 6))

        tk.Label(header, text="CGROUP v2 RESOURCE MONITOR", font=("Segoe UI", 14, "bold"),
                 bg=card_bg, fg=fg_text).pack(side="left")

        self.status_lbl = tk.Label(header, text="Status: Ready", font=("Segoe UI", 10),
                                   bg=card_bg, fg="#34d399")
        self.status_lbl.pack(side="right")

        # Navigation & Controls Bar
        nav = tk.Frame(self.root, bg=card_bg, pady=10, padx=16)
        nav.pack(fill="x", padx=12, pady=6)

        tk.Label(nav, text="Cgroup Path:", font=("Segoe UI", 10, "bold"),
                 bg=card_bg, fg=fg_muted).pack(side="left", padx=(0, 8))

        self.path_var = tk.StringVar(value="/")
        self.path_entry = tk.Entry(nav, textvariable=self.path_var, font=("Consolas", 11),
                                   bg="#0f172a", fg=fg_text, insertbackground=fg_text, relief="flat", width=36)
        self.path_entry.pack(side="left", padx=4, ipady=4)
        self.path_entry.bind("<Return>", lambda e: self.navigate_to(self.path_var.get()))

        tk.Button(nav, text="Inspect", command=lambda: self.navigate_to(self.path_var.get()),
                  bg=accent, fg="white", font=("Segoe UI", 9, "bold"), relief="flat", padx=12, pady=4).pack(side="left", padx=4)

        tk.Button(nav, text="Up (..)", command=self.navigate_up,
                  bg="#334155", fg="white", font=("Segoe UI", 9), relief="flat", padx=10, pady=4).pack(side="left", padx=4)

        self.toggle_btn = tk.Button(nav, text="Pause Live", command=self.toggle_refresh,
                                    bg="#059669", fg="white", font=("Segoe UI", 9, "bold"), relief="flat", padx=12, pady=4)
        self.toggle_btn.pack(side="right", padx=4)

        # Main Split Area
        body = tk.Frame(self.root, bg=bg_dark)
        body.pack(fill="both", expand=True, padx=12, pady=6)

        # Left Panel: Sub-cgroups Explorer
        left_panel = tk.Frame(body, bg=card_bg, width=280, padx=12, pady=12)
        left_panel.pack(side="left", fill="y", padx=(0, 8))
        left_panel.pack_propagate(False)

        tk.Label(left_panel, text="SUB-CGROUPS (Double-Click)", font=("Segoe UI", 9, "bold"),
                 bg=card_bg, fg=fg_muted).pack(anchor="w", pady=(0, 8))

        self.subgroup_list = tk.Listbox(left_panel, bg="#0f172a", fg=fg_text, font=("Consolas", 10),
                                        selectbackground=accent, relief="flat", borderwidth=0)
        self.subgroup_list.pack(fill="both", expand=True)
        self.subgroup_list.bind("<Double-Button-1>", self._on_subgroup_select)

        # Right Panel: Metrics Cards
        right_panel = tk.Frame(body, bg=bg_dark)
        right_panel.pack(side="right", fill="both", expand=True)

        # CPU Card
        self.cpu_card = self._create_metric_card(right_panel, "CPU UTILIZATION (cpu.stat)")
        self.cpu_val_lbl = tk.Label(self.cpu_card, text="0.00 %", font=("Segoe UI", 20, "bold"), bg=card_bg, fg="#38bdf8")
        self.cpu_val_lbl.pack(anchor="w")
        self.cpu_detail_lbl = tk.Label(self.cpu_card, text="Total: 0 usec | User: 0 usec | System: 0 usec",
                                       font=("Consolas", 9), bg=card_bg, fg=fg_muted)
        self.cpu_detail_lbl.pack(anchor="w", pady=(4, 6))
        self.cpu_bar = ttk.Progressbar(self.cpu_card, orient="horizontal", mode="determinate", maximum=100)
        self.cpu_bar.pack(fill="x")

        # Memory Card
        self.mem_card = self._create_metric_card(right_panel, "MEMORY USAGE (memory.current / memory.max)")
        self.mem_val_lbl = tk.Label(self.mem_card, text="0.00 MB / Unlimited", font=("Segoe UI", 18, "bold"), bg=card_bg, fg="#a78bfa")
        self.mem_val_lbl.pack(anchor="w")
        self.mem_detail_lbl = tk.Label(self.mem_card, text="Raw Bytes: 0 | Allocation Limit: Unlimited",
                                       font=("Consolas", 9), bg=card_bg, fg=fg_muted)
        self.mem_detail_lbl.pack(anchor="w", pady=(4, 6))
        self.mem_bar = ttk.Progressbar(self.mem_card, orient="horizontal", mode="determinate", maximum=100)
        self.mem_bar.pack(fill="x")

        # PIDs Card
        self.pids_card = self._create_metric_card(right_panel, "ACTIVE PROCESSES & THREADS (pids.current / pids.max)")
        self.pids_val_lbl = tk.Label(self.pids_card, text="0 Active Tasks", font=("Segoe UI", 18, "bold"), bg=card_bg, fg="#fbbf24")
        self.pids_val_lbl.pack(anchor="w")
        self.pids_detail_lbl = tk.Label(self.pids_card, text="Max Limit: Unlimited",
                                        font=("Consolas", 9), bg=card_bg, fg=fg_muted)
        self.pids_detail_lbl.pack(anchor="w", pady=(4, 0))

    def _create_metric_card(self, parent, title):
        card = tk.Frame(parent, bg="#1b2230", padx=16, pady=14)
        card.pack(fill="x", pady=(0, 10))
        tk.Label(card, text=title, font=("Segoe UI", 9, "bold"), bg="#1b2230", fg="#94a3b8").pack(anchor="w", pady=(0, 6))
        return card

    def navigate_to(self, new_path: str):
        clean = new_path.strip()
        if not clean:
            clean = "/"
        if not clean.startswith("/"):
            clean = "/" + clean
        self.current_path = clean
        self.path_var.set(self.current_path)
        self.prev_cpu_usec = None
        self.prev_time = None
        self.fetch_once()

    def navigate_up(self):
        if self.current_path == "/":
            return
        parent = os.path.dirname(self.current_path.rstrip("/"))
        if not parent:
            parent = "/"
        self.navigate_to(parent)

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
        else:
            self.toggle_btn.config(text="Resume Live", bg="#d97706")
            self.status_lbl.config(text="Status: Paused", fg="#fbbf24")

    def _start_polling(self):
        def worker():
            while True:
                if self.auto_refresh:
                    self.fetch_once()
                time.sleep(self.refresh_interval)

        t = threading.Thread(target=worker, daemon=True)
        t.start()

    def fetch_once(self):
        if not os.path.exists(BINARY_PATH):
            self.root.after(0, lambda: self.status_lbl.config(
                text="Error: C binary not compiled! Run 'make' first.", fg="#f87171"))
            return

        try:
            proc = subprocess.run(
                [BINARY_PATH, "-p", self.current_path, "-j"],
                capture_output=True, text=True, timeout=3
            )
            data = json.loads(proc.stdout.strip())
            self.root.after(0, lambda: self._update_ui(data))
        except Exception as exc:
            self.root.after(0, lambda: self.status_lbl.config(
                text=f"Backend Error: {exc}", fg="#f87171"))

    def _update_ui(self, data: dict):
        if not data.get("valid", False):
            err = data.get("error", "Unknown error")
            self.status_lbl.config(text=f"Error: {err}", fg="#f87171")
            return

        self.status_lbl.config(text=f"Connected: {data.get('name', '/')}", fg="#34d399")

        # Update CPU
        cpu = data["cpu"]
        now = time.time()
        cpu_pct = 0.0
        if self.prev_cpu_usec is not None and self.prev_time is not None:
            dt = now - self.prev_time
            if dt > 0 and cpu["usage_usec"] >= self.prev_cpu_usec:
                cpu_pct = ((cpu["usage_usec"] - self.prev_cpu_usec) / (dt * 1_000_000.0)) * 100.0
        self.prev_cpu_usec = cpu["usage_usec"]
        self.prev_time = now

        self.cpu_val_lbl.config(text=f"{cpu_pct:.2f} %")
        self.cpu_bar["value"] = min(cpu_pct, 100.0)
        self.cpu_detail_lbl.config(
            text=f"Total: {cpu['usage_usec']:,} usec | User: {cpu['user_usec']:,} usec | Sys: {cpu['system_usec']:,} usec"
        )

        # Update Memory
        mem = data["memory"]
        curr_str = format_bytes(mem["current_bytes"])
        if mem["unlimited"]:
            max_str = "Unlimited"
            mem_pct = 0.0
        else:
            max_str = format_bytes(mem["max_bytes"])
            mem_pct = mem["percent"]

        self.mem_val_lbl.config(text=f"{curr_str} / {max_str}")
        self.mem_bar["value"] = min(mem_pct, 100.0)
        self.mem_detail_lbl.config(
            text=f"Raw Bytes: {mem['current_bytes']:,} | Limit: {max_str} ({mem_pct:.1f}%)"
        )

        # Update PIDs
        pids = data["pids"]
        max_pids = "Unlimited" if pids["unlimited"] else str(pids["max"])
        self.pids_val_lbl.config(text=f"{pids['current']} Active Tasks")
        self.pids_detail_lbl.config(text=f"Max PID Limit: {max_pids}")

        # Update Subgroups List only if changed
        new_subs = data.get("subgroups", [])
        current_items = list(self.subgroup_list.get(0, tk.END))
        if current_items != new_subs:
            self.subgroup_list.delete(0, tk.END)
            for sub in new_subs:
                self.subgroup_list.insert(tk.END, sub)

if __name__ == "__main__":
    root = ctk.CTk() if HAS_CTK else tk.Tk()
    app = CgroupMonitorApp(root)
    root.mainloop()

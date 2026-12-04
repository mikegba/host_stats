"""
Native Windows Desktop Pill Bar & Diagnostic Popover Flyout App (tkinter).
Provides a frameless, always-on-top menu-bar widget strip (CPU, RAM, DISK, NET, PSI)
that docks at the top-right or bottom-right of the screen, with click-to-expand
diagnostic popover cards.
"""

from __future__ import annotations

import tkinter as tk
from typing import Dict, Optional
from .collector import HostTelemetryCollector

BG_PILL = "#0f141d"
BG_CARD = "#131924"
BG_PANEL = "#1b2333"
BORDER_COLOR = "#2a354b"
TEXT_MAIN = "#f0f4f8"
TEXT_MUTED = "#8b9bb4"
ACCENT_BLUE = "#38bdf8"
ACCENT_GREEN = "#34d399"
ACCENT_AMBER = "#fbbf24"
ACCENT_RED = "#f87171"
ACCENT_PURPLE = "#a78bfa"


def _status_color(pct: float, warn: float = 70.0, crit: float = 88.0) -> str:
    if pct >= crit:
        return ACCENT_RED
    if pct >= warn:
        return ACCENT_AMBER
    return ACCENT_BLUE


class HostStatsDesktopApp:
    """Frameless menu-bar micro-widget pill + click-to-expand popover flyouts."""

    PILL_W = 540
    PILL_H = 38
    POP_W = 390
    POP_H = 420

    def __init__(self) -> None:
        self.collector = HostTelemetryCollector(history_len=60)
        self.latest: Dict = self.collector.sample()
        self.active_module: Optional[str] = None

        self.root = tk.Tk()
        self.root.title("host_stats")
        self.root.overrideredirect(True)
        self.root.attributes("-topmost", True)
        self.root.attributes("-alpha", 0.96)
        self.root.configure(bg=BG_PILL)

        # Position at top-right of primary screen by default
        sw = self.root.winfo_screenwidth()
        self.pill_x = sw - self.PILL_W - 24
        self.pill_y = 12
        self.root.geometry(f"{self.PILL_W}x{self.PILL_H}+{self.pill_x}+{self.pill_y}")

        self.canvas = tk.Canvas(
            self.root,
            width=self.PILL_W,
            height=self.PILL_H,
            bg=BG_PILL,
            highlightthickness=1,
            highlightbackground=BORDER_COLOR,
        )
        self.canvas.pack(fill=tk.BOTH, expand=True)

        # Drag support & module click regions
        self._drag_start_x = 0
        self._drag_start_y = 0
        self.canvas.bind("<ButtonPress-1>", self._on_pill_press)
        self.canvas.bind("<B1-Motion>", self._on_pill_drag)
        self.canvas.bind("<Button-3>", self._show_context_menu)

        # Context menu
        self.menu = tk.Menu(self.root, tearoff=0, bg=BG_CARD, fg=TEXT_MAIN)
        self.menu.add_command(label="Dock Top-Right", command=self._dock_top_right)
        self.menu.add_command(label="Dock Bottom-Right (Taskbar)", command=self._dock_bottom_right)
        self.menu.add_separator()
        self.menu.add_command(label="Quit host_stats", command=self.root.destroy)

        # Popover window (created once, shown/hidden on module click)
        self.popover = tk.Toplevel(self.root)
        self.popover.overrideredirect(True)
        self.popover.attributes("-topmost", True)
        self.popover.attributes("-alpha", 0.98)
        self.popover.configure(bg=BG_CARD)
        self.popover.withdraw()

        self.pop_canvas = tk.Canvas(
            self.popover,
            width=self.POP_W,
            height=self.POP_H,
            bg=BG_CARD,
            highlightthickness=1,
            highlightbackground=BORDER_COLOR,
        )
        self.pop_canvas.pack(fill=tk.BOTH, expand=True)

        self._module_bounds = {
            "cpu": (24, 132),
            "memory": (133, 228),
            "disk": (229, 328),
            "network": (329, 438),
            "psi": (439, 536),
        }

        self._render_all()
        self.root.after(1000, self._tick)

    def _dock_top_right(self) -> None:
        sw = self.root.winfo_screenwidth()
        self.pill_x = sw - self.PILL_W - 24
        self.pill_y = 12
        self.root.geometry(f"{self.PILL_W}x{self.PILL_H}+{self.pill_x}+{self.pill_y}")
        self._reposition_popover()

    def _dock_bottom_right(self) -> None:
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        self.pill_x = sw - self.PILL_W - 24
        self.pill_y = sh - self.PILL_H - 56
        self.root.geometry(f"{self.PILL_W}x{self.PILL_H}+{self.pill_x}+{self.pill_y}")
        self._reposition_popover()

    def _show_context_menu(self, event: tk.Event) -> None:
        self.menu.tk_popup(event.x_root, event.y_root)

    def _on_pill_press(self, event: tk.Event) -> None:
        self._drag_start_x = event.x
        self._drag_start_y = event.y
        if event.x < 24:
            return
        for mod, (x0, x1) in self._module_bounds.items():
            if x0 <= event.x <= x1:
                if self.active_module == mod:
                    self.active_module = None
                    self.popover.withdraw()
                else:
                    self.active_module = mod
                    self._reposition_popover()
                    self.popover.deiconify()
                self._render_all()
                break

    def _on_pill_drag(self, event: tk.Event) -> None:
        if self._drag_start_x < 24:
            dx = event.x - self._drag_start_x
            dy = event.y - self._drag_start_y
            self.pill_x += dx
            self.pill_y += dy
            self.root.geometry(f"{self.PILL_W}x{self.PILL_H}+{self.pill_x}+{self.pill_y}")
            self._reposition_popover()

    def _reposition_popover(self) -> None:
        if not self.active_module:
            return
        x0, _ = self._module_bounds[self.active_module]
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        px = min(sw - self.POP_W - 12, max(12, self.pill_x + x0 - 40))
        if self.pill_y + self.PILL_H + self.POP_H + 16 < sh:
            py = self.pill_y + self.PILL_H + 6
        else:
            py = self.pill_y - self.POP_H - 6
        self.popover.geometry(f"{self.POP_W}x{self.POP_H}+{px}+{py}")

    def _tick(self) -> None:
        self.latest = self.collector.sample()
        self._render_all()
        self.root.after(1000, self._tick)

    def _render_all(self) -> None:
        self._render_pill()
        if self.active_module:
            self._render_popover(self.active_module)

    def _render_pill(self) -> None:
        c = self.canvas
        c.delete("all")
        d = self.latest

        # Drag handle grip
        for row in range(3):
            for col in range(2):
                gx = 8 + col * 5
                gy = 12 + row * 6
                c.create_oval(gx, gy, gx + 2, gy + 2, fill=TEXT_MUTED, outline="")

        # Highlight active module tab
        if self.active_module in self._module_bounds:
            x0, x1 = self._module_bounds[self.active_module]
            c.create_rectangle(x0, 2, x1, self.PILL_H - 2, fill=BG_PANEL, outline="")
            c.create_line(x0 + 6, self.PILL_H - 2, x1 - 6, self.PILL_H - 2, fill=ACCENT_BLUE, width=2)

        # 1. CPU Module (Sparkline + Per-Core Mini Bars + %)
        cpu_pct = d["cpu"]["total_pct"]
        cpu_col = _status_color(cpu_pct)
        c.create_text(30, 11, text="CPU", fill=TEXT_MUTED, font=("Segoe UI", 7, "bold"), anchor="w")
        c.create_text(30, 25, text=f"{cpu_pct:.0f}%", fill=TEXT_MAIN, font=("Consolas", 9, "bold"), anchor="w")
        cores = d["cpu"]["cores"][:12]
        bx = 68
        for cp in cores:
            bh = max(2, int((cp / 100.0) * 22))
            c.create_rectangle(bx, 30 - bh, bx + 3, 30, fill=_status_color(cp), outline="")
            bx += 4
        c.create_line(132, 6, 132, 32, fill=BORDER_COLOR)

        # 2. Memory Module (Ring Gauge + %)
        mem_pct = d["memory"]["used_pct"]
        mem_col = _status_color(mem_pct, 78.0, 90.0)
        c.create_oval(140, 8, 162, 30, outline=BG_PANEL, width=3)
        c.create_arc(140, 8, 162, 30, start=90, extent=-int(mem_pct * 3.59), style=tk.ARC, outline=mem_col, width=3)
        c.create_text(170, 11, text="RAM", fill=TEXT_MUTED, font=("Segoe UI", 7, "bold"), anchor="w")
        c.create_text(170, 25, text=f"{mem_pct:.0f}%", fill=TEXT_MAIN, font=("Consolas", 9, "bold"), anchor="w")
        c.create_line(228, 6, 228, 32, fill=BORDER_COLOR)

        # 3. Disk Module (R/W Speeds)
        r_mb = d["disk"]["read_mb_s"]
        w_mb = d["disk"]["write_mb_s"]
        c.create_text(236, 11, text="DISK", fill=TEXT_MUTED, font=("Segoe UI", 7, "bold"), anchor="w")
        c.create_text(236, 25, text=f"R {r_mb:.1f}", fill=ACCENT_GREEN, font=("Consolas", 8), anchor="w")
        c.create_text(282, 25, text=f"W {w_mb:.1f}", fill=ACCENT_AMBER, font=("Consolas", 8), anchor="w")
        c.create_line(328, 6, 328, 32, fill=BORDER_COLOR)

        # 4. Network Module (RX / TX)
        rx = d["network"]["rx_kb_s"]
        tx = d["network"]["tx_kb_s"]
        rx_s = f"{rx/1024:.1f}M" if rx >= 1000 else f"{rx:.0f}K"
        tx_s = f"{tx/1024:.1f}M" if tx >= 1000 else f"{tx:.0f}K"
        c.create_text(336, 11, text=f"▼ {rx_s}/s", fill=ACCENT_BLUE, font=("Consolas", 8, "bold"), anchor="w")
        c.create_text(336, 25, text=f"▲ {tx_s}/s", fill=ACCENT_PURPLE, font=("Consolas", 8, "bold"), anchor="w")
        estab = d["network"]["state_counts"].get("ESTAB", 0)
        c.create_text(404, 18, text=f"{estab}sk", fill=TEXT_MUTED, font=("Consolas", 8), anchor="w")
        c.create_line(438, 6, 438, 32, fill=BORDER_COLOR)

        # 5. PSI Pressure Module (4-channel Stall Equalizer)
        psi = d["psi"]
        p_vals = [
            psi["cpu.some"][0],
            psi["memory.some"][0],
            psi["io.some"][0],
            psi["irq.full"][0],
        ]
        max_psi = max(p_vals)
        p_col = ACCENT_GREEN if max_psi < 10 else (ACCENT_AMBER if max_psi < 35 else ACCENT_RED)
        c.create_text(446, 11, text="PSI", fill=TEXT_MUTED, font=("Segoe UI", 7, "bold"), anchor="w")
        c.create_text(446, 25, text=f"{max_psi:.1f}%", fill=p_col, font=("Consolas", 8, "bold"), anchor="w")
        px = 496
        for pv in p_vals:
            ph = max(3, int(min(100.0, pv) / 100.0 * 22))
            c.create_rectangle(px, 30 - ph, px + 6, 30, fill=_status_color(pv, 15.0, 40.0), outline="")
            px += 9

    def _draw_sparkline(self, c: tk.Canvas, x: int, y: int, w: int, h: int, series: list, color: str, max_val: float = 100.0) -> None:
        c.create_rectangle(x, y, x + w, y + h, fill=BG_PANEL, outline=BORDER_COLOR)
        if not series:
            return
        top = max(max_val, max(series) if series else 1.0, 1.0)
        pts = []
        n = len(series)
        for i, val in enumerate(series):
            px = x + int((i / max(1, n - 1)) * w)
            py = y + h - int(min(1.0, val / top) * (h - 4)) - 2
            pts.extend((px, py))
        if len(pts) >= 4:
            c.create_line(*pts, fill=color, width=2, smooth=True)

    def _render_popover(self, mod: str) -> None:
        c = self.pop_canvas
        c.delete("all")
        d = self.latest

        if mod == "cpu":
            cpu = d["cpu"]
            c.create_text(16, 18, text=f"CPU — {d['ncpu']} Logical Cores", fill=TEXT_MAIN, font=("Segoe UI", 11, "bold"), anchor="w")
            c.create_text(self.POP_W - 16, 18, text=f"{cpu['total_pct']:.1f}%", fill=ACCENT_BLUE, font=("Consolas", 13, "bold"), anchor="e")
            c.create_text(
                16,
                40,
                text=f"User {cpu['user_pct']:.1f}%  •  Sys {cpu['sys_pct']:.1f}%  •  DPC/ISR {cpu['dpc_pct']+cpu['intr_pct']:.2f}%  •  Timer {cpu['timer_ms']}ms",
                fill=TEXT_MUTED,
                font=("Consolas", 8),
                anchor="w",
            )
            self._draw_sparkline(c, 16, 54, self.POP_W - 32, 68, cpu["history"], ACCENT_BLUE, 100.0)
            c.create_text(
                16,
                134,
                text=f"Load Avg (1m / 5m / 15m):  {cpu['load'][0]:.2f}  /  {cpu['load'][1]:.2f}  /  {cpu['load'][2]:.2f}",
                fill=TEXT_MAIN,
                font=("Consolas", 8),
                anchor="w",
            )
            # Per-core bars
            c.create_text(16, 156, text="PER-CORE UTILIZATION & CLOCK", fill=TEXT_MUTED, font=("Segoe UI", 8, "bold"), anchor="w")
            cores = cpu["cores"][:12]
            freqs = cpu["freqs_mhz"][:12]
            for idx, cp in enumerate(cores):
                col = idx % 2
                row = idx // 2
                cx = 16 + col * 184
                cy = 172 + row * 18
                c.create_text(cx, cy, text=f"C{idx:<2}", fill=TEXT_MUTED, font=("Consolas", 8), anchor="w")
                c.create_rectangle(cx + 28, cy - 5, cx + 118, cy + 5, fill=BG_PANEL, outline="")
                bw = int((cp / 100.0) * 90)
                c.create_rectangle(cx + 28, cy - 5, cx + 28 + bw, cy + 5, fill=_status_color(cp), outline="")
                mhz = freqs[idx] if idx < len(freqs) else 0
                c.create_text(cx + 124, cy, text=f"{cp:4.0f}% {mhz}M", fill=TEXT_MAIN, font=("Consolas", 7), anchor="w")

            c.create_text(16, 290, text="TOP CPU PROCESSES", fill=TEXT_MUTED, font=("Segoe UI", 8, "bold"), anchor="w")
            for idx, p in enumerate(d["processes"]["top_cpu"][:5]):
                py = 310 + idx * 20
                c.create_text(16, py, text=f"{p['name'][:24]}", fill=TEXT_MAIN, font=("Consolas", 8), anchor="w")
                c.create_text(240, py, text=f"PID {p['pid']}", fill=TEXT_MUTED, font=("Consolas", 8), anchor="w")
                c.create_text(self.POP_W - 16, py, text=f"{p['cpu_pct']:5.1f}%", fill=ACCENT_BLUE, font=("Consolas", 8, "bold"), anchor="e")

        elif mod == "memory":
            mem = d["memory"]
            c.create_text(16, 18, text="Memory & Windows Page Lists", fill=TEXT_MAIN, font=("Segoe UI", 11, "bold"), anchor="w")
            c.create_text(self.POP_W - 16, 18, text=f"{mem['used_gb']}/{mem['total_gb']} GB ({mem['used_pct']:.0f}%)", fill=ACCENT_GREEN, font=("Consolas", 11, "bold"), anchor="e")
            c.create_text(
                16,
                40,
                text=f"Avail {mem['avail_gb']} GB  •  Standby/Cache {mem['cache_gb']} GB  •  Commit {mem['commit_gb']}/{mem['commit_limit_gb']} GB ({mem['commit_pct']:.0f}%)",
                fill=TEXT_MUTED,
                font=("Consolas", 8),
                anchor="w",
            )
            self._draw_sparkline(c, 16, 54, self.POP_W - 32, 68, mem["history"], ACCENT_GREEN, 100.0)
            c.create_text(
                16,
                138,
                text=f"Nonpaged Pool: {mem['nonpaged_mb']:.0f} MB   •   Paged Pool: {mem['paged_mb']:.0f} MB   •   Handles: {mem['handles']:,}",
                fill=TEXT_MAIN,
                font=("Consolas", 8),
                anchor="w",
            )
            c.create_text(16, 168, text="TOP MEMORY WORKING SET (RSS)", fill=TEXT_MUTED, font=("Segoe UI", 8, "bold"), anchor="w")
            for idx, p in enumerate(d["processes"]["top_mem"][:6]):
                py = 190 + idx * 22
                c.create_text(16, py, text=f"{p['name'][:24]}", fill=TEXT_MAIN, font=("Consolas", 8), anchor="w")
                c.create_text(220, py, text=f"PID {p['pid']} ({p['threads']}t)", fill=TEXT_MUTED, font=("Consolas", 8), anchor="w")
                c.create_text(self.POP_W - 16, py, text=f"{p['rss_mb']:6.1f} MB", fill=ACCENT_GREEN, font=("Consolas", 8, "bold"), anchor="e")

        elif mod == "disk":
            dk = d["disk"]
            c.create_text(16, 18, text="Disk Throughput & Mounted Volumes", fill=TEXT_MAIN, font=("Segoe UI", 11, "bold"), anchor="w")
            c.create_text(
                16,
                42,
                text=f"Read: {dk['read_mb_s']:.2f} MB/s    •    Write: {dk['write_mb_s']:.2f} MB/s",
                fill=ACCENT_GREEN,
                font=("Consolas", 9, "bold"),
                anchor="w",
            )
            self._draw_sparkline(c, 16, 58, self.POP_W - 32, 70, dk["r_history"], ACCENT_GREEN, 50.0)
            c.create_text(16, 146, text="MOUNTED FILESYSTEM VOLUMES", fill=TEXT_MUTED, font=("Segoe UI", 8, "bold"), anchor="w")
            for idx, v in enumerate(dk["volumes"]):
                vy = 172 + idx * 48
                c.create_text(16, vy, text=f"Volume {v['mount']} (NTFS)", fill=TEXT_MAIN, font=("Segoe UI", 9, "bold"), anchor="w")
                c.create_text(self.POP_W - 16, vy, text=f"{v['used_gb']} / {v['total_gb']} GB ({v['pct']}%)", fill=TEXT_MUTED, font=("Consolas", 8), anchor="e")
                c.create_rectangle(16, vy + 14, self.POP_W - 16, vy + 24, fill=BG_PANEL, outline="")
                vw = int((v["pct"] / 100.0) * (self.POP_W - 32))
                c.create_rectangle(16, vy + 14, 16 + vw, vy + 24, fill=_status_color(v["pct"], 75, 90), outline="")

        elif mod == "network":
            net = d["network"]
            c.create_text(16, 18, text="Network & Per-Socket TCP Telemetry", fill=TEXT_MAIN, font=("Segoe UI", 11, "bold"), anchor="w")
            c.create_text(
                16,
                40,
                text=f"▼ RX: {net['rx_kb_s']:.1f} KB/s   •   ▲ TX: {net['tx_kb_s']:.1f} KB/s   •   ESTAB: {net['state_counts']['ESTAB']}  LISTEN: {net['state_counts']['LISTEN']}",
                fill=ACCENT_BLUE,
                font=("Consolas", 8, "bold"),
                anchor="w",
            )
            self._draw_sparkline(c, 16, 54, self.POP_W - 32, 64, net["rx_history"], ACCENT_BLUE, 500.0)
            c.create_text(16, 134, text="ACTIVE INTERFACES", fill=TEXT_MUTED, font=("Segoe UI", 8, "bold"), anchor="w")
            for idx, nic in enumerate(net["interfaces"][:2]):
                ny = 152 + idx * 18
                c.create_text(16, ny, text=f"{nic['name'][:28]}", fill=TEXT_MAIN, font=("Consolas", 8), anchor="w")
                c.create_text(self.POP_W - 16, ny, text=f"{nic['speed_mbps']} Mbps • MTU {nic['mtu']} • Drops {nic['drops']}", fill=TEXT_MUTED, font=("Consolas", 7), anchor="e")

            c.create_text(16, 198, text="LIVE PER-SOCKET TCP CONNECTIONS (Domain 154)", fill=TEXT_MUTED, font=("Segoe UI", 8, "bold"), anchor="w")
            for idx, sk in enumerate(net["sockets"][:8]):
                sy = 218 + idx * 22
                c.create_text(16, sy, text=f"{sk['process'][:14]} ({sk['pid']})", fill=TEXT_MAIN, font=("Consolas", 8, "bold"), anchor="w")
                c.create_text(155, sy, text=f"→ {sk['remote'][:21]}", fill=TEXT_MUTED, font=("Consolas", 8), anchor="w")
                c.create_text(self.POP_W - 16, sy, text=sk["state"], fill=ACCENT_GREEN if sk["state"] == "ESTAB" else ACCENT_AMBER, font=("Consolas", 7, "bold"), anchor="e")

        elif mod == "psi":
            psi = d["psi"]
            c.create_text(16, 18, text="PSI — Pressure Stall Information", fill=TEXT_MAIN, font=("Segoe UI", 11, "bold"), anchor="w")
            c.create_text(
                16,
                40,
                text="Linux-Parity EWMA Resource Stall % (10s / 1m / 5m Windows)",
                fill=TEXT_MUTED,
                font=("Segoe UI", 8),
                anchor="w",
            )
            rows = [
                ("cpu.some", "CPU Stall (some)", "Runnable threads delayed by CPU saturation"),
                ("memory.some", "Memory Stall (some)", "Hard page-in / transition fault delay"),
                ("memory.full", "Memory Thrash (full)", "All active threads stalled on memory"),
                ("io.some", "Disk I/O Stall (some)", "Threads waiting on PhysicalDisk queue"),
                ("io.full", "Disk I/O Bound (full)", "Host I/O queue stall across active work"),
                ("irq.full", "IRQ / DPC Stall (full)", "Hardware interrupt + DPC storm overhead"),
            ]
            for idx, (key, title, desc) in enumerate(rows):
                ry = 72 + idx * 54
                vals = psi[key]
                col = _status_color(vals[0], 15.0, 40.0)
                c.create_text(16, ry, text=title, fill=TEXT_MAIN, font=("Segoe UI", 9, "bold"), anchor="w")
                c.create_text(
                    self.POP_W - 16,
                    ry,
                    text=f"10s: {vals[0]:4.1f}%  1m: {vals[1]:4.1f}%  5m: {vals[2]:4.1f}%",
                    fill=col,
                    font=("Consolas", 8, "bold"),
                    anchor="e",
                )
                c.create_text(16, ry + 15, text=desc, fill=TEXT_MUTED, font=("Segoe UI", 7), anchor="w")
                c.create_rectangle(16, ry + 27, self.POP_W - 16, ry + 34, fill=BG_PANEL, outline="")
                bw = int(min(100.0, vals[0]) / 100.0 * (self.POP_W - 32))
                c.create_rectangle(16, ry + 27, 16 + bw, ry + 34, fill=col, outline="")

    def run(self) -> None:
        self.root.mainloop()


if __name__ == "__main__":
    app = HostStatsDesktopApp()
    app.run()

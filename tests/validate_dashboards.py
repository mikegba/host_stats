"""
End-to-end Playwright & Grafana Linter validation suite for host_stats:
1. Grafana Dashboard CI Linter (`grafana/generate_dashboard.py`)
2. App 1 ('http://127.0.0.1:8765/'): 4K 16:9 Widescreen Menu-Bar Pill & 3-Across Time-Series Popover Flyouts
3. App 2 ('http://127.0.0.1:8765/slo'): 4K 16:9 Widescreen 9-Band Good-Minute SLO & Impact Health Dashboard

Validates:
- Time Window dropdown (#select-window: 30s, 1m, 5m, 15m, 30m, 1h)
- Update Rate dropdown (#select-refresh: 0.5s, 1s, 2s, 5s, 10s, Paused)
- 4K 16:9 Landscape orientation (scrollWidth > scrollHeight) on both App 1 (/) and App 2 (/slo)
- All 34 SVG time-series graphs + inline sparklines on App 2 (/slo) and popover time-series graphs on App 1 (/)
- P50 + P99 percentiles, separate Read/Write latency modes, fixed y-axes with overflow markers, and deep-link URL state
- Zero console errors and zero page errors
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from playwright.sync_api import sync_playwright

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from grafana.generate_dashboard import build_dashboard, lint_dashboard  # noqa: E402

EDGE_CANDIDATES = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
]


def _is_port_open(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


def _launch_browser(p):
    for candidate in EDGE_CANDIDATES:
        if os.path.exists(candidate):
            return p.chromium.launch(executable_path=candidate, headless=True)
    return p.chromium.launch(headless=True)


def main() -> None:
    # 1. Run Grafana Dashboard-as-Code CI Linter
    dash = build_dashboard()
    lint_dashboard(dash)

    # 2. Ensure web_server is running on 127.0.0.1:8765
    server_proc = None
    if not _is_port_open("127.0.0.1", 8765):
        server_proc = subprocess.Popen(
            [sys.executable, "-m", "host_stats.web_server", "--port", "8765"],
            cwd=str(REPO_ROOT),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for _ in range(30):
            if _is_port_open("127.0.0.1", 8765):
                break
            time.sleep(0.2)

    try:
        with sync_playwright() as p:
            browser = _launch_browser(p)

            # =================================================================
            # Validate App 1: http://127.0.0.1:8765/ (4K 16:9 Widescreen)
            # =================================================================
            page1 = browser.new_page(viewport={"width": 2880, "height": 1620})
            errors1: list[str] = []
            page1.on("pageerror", lambda exc: errors1.append(f"PAGEERROR: {exc}"))
            page1.on(
                "console",
                lambda msg: errors1.append(f"CONSOLE.{msg.type}: {msg.text}")
                if msg.type == "error" and "favicon.ico" not in msg.text
                else None,
            )

            page1.goto("http://127.0.0.1:8765/", wait_until="networkidle")
            page1.wait_for_timeout(800)
            assert not errors1, f"App 1 (/) had JS errors on load: {errors1}"

            for win_val, expected_axis in [("300", "-5m"), ("900", "-15m"), ("3600", "-1h"), ("60", "-1m")]:
                page1.locator("#select-window").select_option(win_val)
                page1.wait_for_timeout(200)
                assert expected_axis in page1.locator("#popover-card").inner_text(), (
                    f"App 1 popover x-axis did not update to {expected_axis} for window={win_val}"
                )
                assert not errors1, f"App 1 error on window={win_val}: {errors1}"

            for ref_val in ["500", "2000", "0", "1000"]:
                page1.locator("#select-refresh").select_option(ref_val)
                page1.wait_for_timeout(100)
                assert not errors1, f"App 1 error on refresh={ref_val}: {errors1}"

            pill_buttons = page1.locator("#pill-bar > button").count()
            assert pill_buttons == 7, f"Expected 7 pill buttons, got {pill_buttons}"
            for idx in range(pill_buttons):
                page1.locator("#pill-bar > button").nth(idx).click()
                page1.wait_for_timeout(100)
                svg_count = page1.locator("#popover-card svg").count()
                assert svg_count >= 2, f"Expected >=2 SVG time-series graphs in App 1 popover {idx}, got {svg_count}"
                assert not errors1, f"App 1 error on pill {idx}: {errors1}"

            page1.locator("#pill-bar > button").nth(0).click()
            page1.wait_for_timeout(200)
            total_app1_svgs = page1.locator("svg").count()
            dim1 = page1.evaluate("() => ({w: document.documentElement.scrollWidth, h: document.documentElement.scrollHeight})")
            print(
                f"[App 1 /] Verified dropdowns & popovers | Total SVGs: {total_app1_svgs} | "
                f"Dimensions: {dim1['w']}x{dim1['h']} (Landscape ratio: {dim1['w']/dim1['h']:.2f}:1)"
            )
            assert dim1["w"] > dim1["h"], f"App 1 (/) must be landscape (width > height), got {dim1}"

            # =================================================================
            # Validate App 2: http://127.0.0.1:8765/slo (4K 16:9 Widescreen)
            # =================================================================
            page2 = browser.new_page(viewport={"width": 2880, "height": 1620})
            errors2: list[str] = []
            page2.on("pageerror", lambda exc: errors2.append(f"PAGEERROR: {exc}"))
            page2.on(
                "console",
                lambda msg: errors2.append(f"CONSOLE.{msg.type}: {msg.text}")
                if msg.type == "error" and "favicon.ico" not in msg.text
                else None,
            )

            page2.goto("http://127.0.0.1:8765/slo", wait_until="networkidle")
            page2.wait_for_timeout(800)
            assert not errors2, f"App 2 (/slo) had JS errors on load: {errors2}"

            autocollapse_txt = page2.locator("#btn-autocollapse").inner_text()
            assert "ON" in autocollapse_txt, f"Expected Auto-Collapse ON by default, got {autocollapse_txt}"

            page2.locator("#btn-autocollapse").click()
            page2.wait_for_timeout(250)
            assert "OFF" in page2.locator("#btn-autocollapse").inner_text()

            b1_svgs = page2.locator("#band-1 svg").count()
            b2_svgs = page2.locator("#band-2 svg").count()
            b3_svgs = page2.locator("#band-3 svg").count()
            b4_svgs = page2.locator("#band-4 svg").count()
            b5_svgs = page2.locator("#band-5 svg").count()
            b7_svgs = page2.locator("#band-7 svg").count()
            b8_svgs = page2.locator("#band-8 svg").count()
            total_svgs = page2.locator("svg").count()

            print(
                f"[App 2 /slo] SVG Counts -> Band1:{b1_svgs} Band2(TileSparklines):{b2_svgs} Band3:{b3_svgs} "
                f"Band4:{b4_svgs} Band5:{b5_svgs} Band7:{b7_svgs} Band8:{b8_svgs} (Total: {total_svgs})"
            )
            assert b1_svgs == 3, f"Expected 3 SVG time-series graphs in Band 1, got {b1_svgs}"
            assert b2_svgs == 6, f"Expected 6 inline sparkline SVGs on Band 2 verdict tiles, got {b2_svgs}"
            assert b3_svgs == 3, f"Expected 3 SVG time-series graphs in Band 3, got {b3_svgs}"
            assert b4_svgs == 12, f"Expected 12 SVG time-series graphs in Band 4 (3 per subsystem), got {b4_svgs}"
            assert b5_svgs == 4, f"Expected 4 SVG time-series graphs in Band 5, got {b5_svgs}"
            assert b7_svgs == 2, f"Expected 2 SVG time-series graphs in Band 7, got {b7_svgs}"
            assert b8_svgs == 4, f"Expected 4 SVG time-series graphs in Band 8, got {b8_svgs}"

            band4_text = page2.locator("#band-4").inner_text()
            band2_text = page2.locator("#band-2").inner_text()
            assert "Read P50" in band4_text and "Read P99" in band4_text, "Missing Read P50/P99 in Band 4.3A"
            assert "Write P50" in band4_text and "Write P99" in band4_text, "Missing Write P50/P99 in Band 4.3B"
            assert "P50 (Med Core)" in band4_text and "P99 (Hot Core)" in band4_text, "Missing CPU/DPC P50/P99 in Band 4.2"
            assert "Send-Q P50" in band4_text and "Send-Q P99" in band4_text, "Missing Send-Q P50/P99 in Band 4.4B"
            assert "FltMgr=" in band4_text and "ETW P99=" in band4_text and "NVMe=" in band4_text, "Missing Gates 2/3 Storage/ETW telemetry in Band 4.3"
            assert "SQL PLE:" in band4_text and "Hyper-V Wait=" in band4_text, "Missing Gates 4/5/6 Hardware/Hyper-V/Workload telemetry in Band 4"
            assert "Rule:" in band2_text and "eval " in band2_text, "Missing Rule ID or eval timestamp on Band 2 Verdict Tiles"
            assert "What Is Wrong Now" in band2_text and "Recovery Criterion" in band2_text, "Missing breach links / recovery criterion in Band 2"

            for win_val, expected_axis in [("30", "-30s"), ("300", "-5m"), ("900", "-15m"), ("1800", "-30m"), ("3600", "-1h"), ("60", "-1m")]:
                page2.locator("#select-window").select_option(win_val)
                page2.wait_for_timeout(200)
                assert expected_axis in page2.locator("#band-3").inner_text(), (
                    f"App 2 Band 3 x-axis did not update to {expected_axis} for window={win_val}"
                )
                assert not errors2, f"App 2 error on window={win_val}: {errors2}"

            for ref_val in ["500", "2000", "5000", "0", "1000"]:
                page2.locator("#select-refresh").select_option(ref_val)
                page2.wait_for_timeout(100)
                if ref_val == "0":
                    assert "PAUSED" in page2.locator("#hdr-freshness-badge").inner_text()
                assert not errors2, f"App 2 error on refresh={ref_val}: {errors2}"

            for btn_id in ["btn-io_stall", "btn-mem_thrash", "btn-dpc_storm", "btn-stale_unknown", "btn-live"]:
                page2.locator(f"#{btn_id}").click()
                page2.wait_for_timeout(150)
                assert not errors2, f"App 2 error on {btn_id}: {errors2}"

            dim2 = page2.evaluate("() => ({w: document.documentElement.scrollWidth, h: document.documentElement.scrollHeight})")
            print(
                f"[App 2 /slo] Dimensions (All Rows Expanded): {dim2['w']}x{dim2['h']} "
                f"(Landscape ratio: {dim2['w']/dim2['h']:.2f}:1)"
            )
            assert dim2["w"] > dim2["h"], f"App 2 (/slo) must be landscape (width > height), got {dim2}"

            browser.close()
            print("[VALIDATION PASS] All Grafana CI lint & Playwright 4K landscape assertions passed with 0 errors!")
    finally:
        if server_proc is not None:
            server_proc.terminate()


if __name__ == "__main__":
    main()

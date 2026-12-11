"""The OS seam: the shared engine fails fast; each backend implements every seam method."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from host_stats.collector import HostTelemetryCollector  # noqa: E402

SEAM = ("_init_platform", "_self_rss_bytes", "platform_info", "_query_cpu", "_query_memory",
        "_query_disks_and_procs", "_query_network_and_sockets", "_update_psi_and_load")


class SeamTest(unittest.TestCase):
    def test_shared_engine_alone_fails_fast(self) -> None:
        with self.assertRaisesRegex(NotImplementedError, "does not implement _init_platform"):
            HostTelemetryCollector(history_len=60)

    def test_windows_backend_implements_the_whole_seam(self) -> None:
        # Importable on any OS (ctypes.wintypes is pure Python); constructing it needs Windows.
        from host_stats.windows_collector import WindowsHostTelemetryCollector

        self.assertTrue(issubclass(WindowsHostTelemetryCollector, HostTelemetryCollector))
        missing = [m for m in SEAM if getattr(WindowsHostTelemetryCollector, m) is getattr(HostTelemetryCollector, m)]
        self.assertEqual(missing, [])

    @unittest.skipUnless(sys.platform.startswith("linux"), "linux_collector imports pwd")
    def test_linux_backend_implements_the_whole_seam(self) -> None:
        from host_stats.linux_collector import LinuxHostTelemetryCollector

        missing = [m for m in SEAM if getattr(LinuxHostTelemetryCollector, m) is getattr(HostTelemetryCollector, m)]
        self.assertEqual(missing, [])


@unittest.skipUnless(sys.platform.startswith("linux"), "needs the Linux backend")
class LinuxNoPsiFallbackTest(unittest.TestCase):
    def test_kernel_without_psi_uses_the_shared_model(self) -> None:
        from host_stats.collector import create_collector

        coll = create_collector(history_len=60)
        coll._has_kernel_psi = False
        cpu = {"total_pct": 80.0, "dpc_p99_pct": 2.0, "dpc_pct": 1.0, "intr_pct": 0.5}
        samples = coll._update_psi_and_load(cpu, {"used_pct": 50.0, "commit_pct": 40.0}, {"read_mb_s": 1.0, "write_mb_s": 1.0})
        self.assertEqual(set(samples), {"cpu.some", "memory.some", "memory.full", "io.some", "io.full", "irq.full"})
        self.assertGreater(samples["cpu.some"], 0.0, "80% CPU drives the synthesized cpu.some model")


if __name__ == "__main__":
    unittest.main()

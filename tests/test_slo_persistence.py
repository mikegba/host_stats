from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from host_stats.collector import SLO_WINDOW_MIN, create_collector
from host_stats.slo_store import SCHEMA_VERSION, serialize_slo_state


class _Clock:
    def __init__(self, t: float = 6000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


class SloRestartPersistenceTest(unittest.TestCase):
    def test_same_minute_restart_preserves_history_and_in_progress_bad_verdict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "slo_state.json"
            clock = _Clock(6000.0)  # minute 100
            c1 = create_collector(history_len=60, state_path=state_path, clock=clock)
            try:
                for m in (101, 102, 103):
                    clock.t = m * 60.0 + 5.0
                    c1._cur_min_a_good = True
                    c1._cur_min_b_good = True
                    c1.sample()
                # Force a bad verdict mid-minute 103 and persist it
                c1._cur_min_a_good = False
                c1._sli_cur_good["SLI-A1"] = False
                c1.save_slo_state()
            finally:
                c1.close()

            self.assertTrue(state_path.exists())
            tmp_files = list(Path(tmp).glob("*.tmp.*"))
            self.assertEqual(tmp_files, [], "atomic write leaves no temporary file behind")

            # Restart in the same minute 103 (10 seconds later)
            clock2 = _Clock(103 * 60.0 + 15.0)
            c2 = create_collector(history_len=60, state_path=state_path, clock=clock2)
            try:
                snap = c2.view_snapshot()
                self.assertEqual(len(c2.slo_minutes_a), 3)
                self.assertIs(
                    c2._cur_min_a_good,
                    False,
                    "a bad sample earlier in the same minute stays bad across restart",
                )
                self.assertIs(c2._sli_cur_good.get("SLI-A1"), False)
                self.assertTrue(snap["slo"]["persistence"]["enabled"])
                self.assertEqual(snap["slo"]["persistence"]["status"], "active")
                self.assertEqual(snap["slo"]["persistence"]["restored_minutes"], 4)
            finally:
                c2.close()

    def test_multi_minute_downtime_records_skipped_minutes_as_unknown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "slo_state.json"
            clock = _Clock(200 * 60.0 + 5.0)
            c1 = create_collector(history_len=60, state_path=state_path, clock=clock)
            try:
                c1._cur_min_a_good = True
                c1._cur_min_b_good = True
                clock.t = 201 * 60.0 + 5.0
                c1.sample()
                c1._cur_min_a_good = True
                c1._cur_min_b_good = True
                c1.save_slo_state()
            finally:
                c1.close()

            # Restart 5 minutes later at minute 206 (minutes 202, 203, 204, 205 were skipped while down)
            clock2 = _Clock(206 * 60.0 + 5.0)
            c2 = create_collector(history_len=60, state_path=state_path, clock=clock2)
            try:
                self.assertEqual(
                    list(c2.slo_minutes_a),
                    [1, 1, None, None, None, None],
                    "2 good minutes followed by 4 unknown downtime minutes",
                )
                self.assertEqual(
                    list(c2._sli_minutes["SLI-A1"])[-4:],
                    [None, None, None, None],
                )
            finally:
                c2.close()

    def test_corrupt_or_future_state_file_is_contained_without_crashing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "slo_state.json"
            bad_payloads = [
                b"{not valid json",
                json.dumps({"schema_version": 99}).encode("utf-8"),
                json.dumps(
                    {
                        **serialize_slo_state(
                            window_min=SLO_WINDOW_MIN,
                            cur_minute_idx=100,
                            lens_started=True,
                            cur_min_a_good=True,
                            cur_min_b_good=True,
                            slo_minutes_a=[True],  # bool instead of 0/1/null must be rejected
                            slo_minutes_b=[1],
                            sli_minutes={},
                            sli_cur_good={},
                        )
                    }
                ).encode("utf-8"),
                json.dumps(
                    serialize_slo_state(
                        window_min=SLO_WINDOW_MIN,
                        cur_minute_idx=999_999_999,  # future minute index
                        lens_started=True,
                        cur_min_a_good=True,
                        cur_min_b_good=True,
                        slo_minutes_a=[1, 1],
                        slo_minutes_b=[1, 1],
                        sli_minutes={},
                        sli_cur_good={},
                    )
                ).encode("utf-8"),
            ]
            for payload in bad_payloads:
                state_path.write_bytes(payload)
                c = create_collector(history_len=60, state_path=state_path, clock=_Clock(6000.0))
                try:
                    snap = c.view_snapshot()
                    self.assertTrue(
                        snap["slo"]["persistence"]["status"].startswith("error:"),
                        snap["slo"]["persistence"],
                    )
                    self.assertEqual(len(c.slo_minutes_a), 0)
                finally:
                    c.close()

    def test_attach_slo_state_file_hydrates_post_init(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "slo_state.json"
            clock = _Clock(300 * 60.0 + 5.0)
            state = serialize_slo_state(
                window_min=SLO_WINDOW_MIN,
                cur_minute_idx=298,
                lens_started=True,
                cur_min_a_good=True,
                cur_min_b_good=True,
                slo_minutes_a=[1, 0, 1],
                slo_minutes_b=[1, 1, 1],
                sli_minutes={"SLI-A1": [1, 1, 1]},
                sli_cur_good={"SLI-A1": True},
            )
            state_path.write_text(json.dumps(state), encoding="utf-8")

            c = create_collector(history_len=60, clock=clock)
            try:
                c.attach_slo_state_file(state_path)
                # Saved at 298, attached at 300 -> 298 folded (1), 299 skipped (None)
                self.assertEqual(list(c.slo_minutes_a), [1, 0, 1, 1, None])
                self.assertEqual(c.view_snapshot()["slo"]["persistence"]["restored_minutes"], 4)
            finally:
                c.close()


if __name__ == "__main__":
    unittest.main()

"""
Persistent Good-Minute SLO state store for host_stats.

Serializes and validates the collector's rolling SLO minute history (Lens A, Lens B, and
per-SLI minute rings plus the active clock minute's in-progress state) to a local JSON
file using atomic write-and-replace (`os.replace`), so restarting the collector preserves
the rolling compliance and error-budget window while accounting for any whole minutes the
process was down as ``None`` (unknown).
"""

from __future__ import annotations

import json
import os
import sys
from collections import deque
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

SCHEMA_VERSION = 1


class SloStoreError(Exception):
    """Raised when a persisted SLO state file is unreadable, corrupt, or fails validation."""


def default_slo_state_path() -> Path:
    """Return the default per-user state file path for the running OS."""
    env_override = os.environ.get("HOST_STATS_SLO_STATE_PATH", "").strip()
    if env_override and env_override.lower() not in ("off", "none", "0", "false"):
        return Path(env_override)
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        return Path(base) / "host_stats" / "slo_state.json"
    state_home = os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state")
    return Path(state_home) / "host_stats" / "slo_state.json"


def _validate_minute_val(val: Any, field: str) -> Optional[int]:
    if val is None:
        return None
    if isinstance(val, bool) or not isinstance(val, int) or val not in (0, 1):
        raise SloStoreError(f"invalid minute value in {field}: {val!r} (expected 0, 1, or null)")
    return val


def _validate_cur_good(val: Any, field: str) -> Optional[bool]:
    if val is None:
        return None
    if not isinstance(val, bool):
        raise SloStoreError(f"invalid current-minute state in {field}: {val!r} (expected bool or null)")
    return val


def serialize_slo_state(
    *,
    window_min: int,
    cur_minute_idx: int,
    lens_started: bool,
    cur_min_a_good: Optional[bool],
    cur_min_b_good: Optional[bool],
    slo_minutes_a: "deque[Optional[int]] | List[Optional[int]]",
    slo_minutes_b: "deque[Optional[int]] | List[Optional[int]]",
    sli_minutes: Dict[str, "deque[Optional[int]] | List[Optional[int]]"],
    sli_cur_good: Dict[str, Optional[bool]],
) -> Dict[str, Any]:
    """Build a JSON-serializable dictionary representing the collector's SLO state."""
    cap = max(1, int(window_min) - 1)
    return {
        "schema_version": SCHEMA_VERSION,
        "window_min": int(window_min),
        "cur_minute_idx": int(cur_minute_idx),
        "lens_started": bool(lens_started),
        "cur_min_a_good": cur_min_a_good,
        "cur_min_b_good": cur_min_b_good,
        "slo_minutes_a": list(slo_minutes_a)[-cap:],
        "slo_minutes_b": list(slo_minutes_b)[-cap:],
        "sli_minutes": {str(k): list(v)[-cap:] for k, v in sli_minutes.items()},
        "sli_cur_good": {str(k): v for k, v in sli_cur_good.items()},
    }


def deserialize_slo_state(raw: Any, expected_window_min: int) -> Dict[str, Any]:
    """Validate a decoded JSON object and return normalized SLO state fields."""
    if not isinstance(raw, dict):
        raise SloStoreError("SLO state root is not a JSON object")
    if raw.get("schema_version") != SCHEMA_VERSION:
        raise SloStoreError(f"unsupported schema_version: {raw.get('schema_version')!r}")
    win = raw.get("window_min")
    if isinstance(win, bool) or not isinstance(win, int) or win != expected_window_min:
        raise SloStoreError(f"window_min mismatch: file has {win!r}, expected {expected_window_min}")
    cur_idx = raw.get("cur_minute_idx")
    if isinstance(cur_idx, bool) or not isinstance(cur_idx, int) or cur_idx < 0:
        raise SloStoreError(f"invalid cur_minute_idx: {cur_idx!r}")
    lens_started = raw.get("lens_started")
    if not isinstance(lens_started, bool):
        raise SloStoreError(f"invalid lens_started: {lens_started!r}")

    cur_a = _validate_cur_good(raw.get("cur_min_a_good"), "cur_min_a_good")
    cur_b = _validate_cur_good(raw.get("cur_min_b_good"), "cur_min_b_good")

    raw_a = raw.get("slo_minutes_a")
    raw_b = raw.get("slo_minutes_b")
    if not isinstance(raw_a, list) or not isinstance(raw_b, list):
        raise SloStoreError("slo_minutes_a and slo_minutes_b must be lists")
    cap = max(1, expected_window_min - 1)
    mins_a = [_validate_minute_val(x, "slo_minutes_a") for x in raw_a[-cap:]]
    mins_b = [_validate_minute_val(x, "slo_minutes_b") for x in raw_b[-cap:]]

    raw_sli_mins = raw.get("sli_minutes")
    raw_sli_cur = raw.get("sli_cur_good")
    if not isinstance(raw_sli_mins, dict) or not isinstance(raw_sli_cur, dict):
        raise SloStoreError("sli_minutes and sli_cur_good must be objects")

    sli_mins: Dict[str, List[Optional[int]]] = {}
    for sid, arr in raw_sli_mins.items():
        if not isinstance(sid, str) or not isinstance(arr, list):
            raise SloStoreError(f"invalid sli_minutes entry for {sid!r}")
        sli_mins[sid] = [_validate_minute_val(x, f"sli_minutes[{sid}]") for x in arr[-cap:]]

    sli_cur: Dict[str, Optional[bool]] = {}
    for sid, val in raw_sli_cur.items():
        if not isinstance(sid, str):
            raise SloStoreError(f"invalid sli_cur_good key {sid!r}")
        sli_cur[sid] = _validate_cur_good(val, f"sli_cur_good[{sid}]")

    return {
        "cur_minute_idx": cur_idx,
        "lens_started": lens_started,
        "cur_min_a_good": cur_a,
        "cur_min_b_good": cur_b,
        "slo_minutes_a": mins_a,
        "slo_minutes_b": mins_b,
        "sli_minutes": sli_mins,
        "sli_cur_good": sli_cur,
    }


def save_slo_state_file(path: Union[str, os.PathLike], state: Dict[str, Any]) -> None:
    """Atomically write ``state`` to ``path`` via a same-directory temporary file."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f"{target.name}.tmp.{os.getpid()}")
    payload = json.dumps(state, separators=(",", ":"), sort_keys=True).encode("utf-8")
    try:
        with open(tmp, "wb") as fh:
            fh.write(payload)
            fh.flush()
        os.replace(tmp, target)
    except OSError as exc:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass
        raise SloStoreError(f"{type(exc).__name__}: {exc}") from exc


def load_slo_state_file(path: Union[str, os.PathLike], expected_window_min: int) -> Optional[Dict[str, Any]]:
    """Load and validate ``path``. Returns ``None`` if the file does not exist yet."""
    target = Path(path)
    if not target.exists():
        return None
    try:
        raw_bytes = target.read_bytes()
        raw = json.loads(raw_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise SloStoreError(f"{type(exc).__name__}: {exc}") from exc
    return deserialize_slo_state(raw, expected_window_min=expected_window_min)

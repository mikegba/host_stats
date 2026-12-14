"""
Linux telemetry backend for host_stats.

Produces the same snapshot schema as the Windows NT collector (so the shared catalog,
pmie rules, SLI/SLO engine and both web UIs work unchanged), but sources every value
from the Linux kernel's own accounting instead of synthesising it:

- CPU:      /proc/stat (user/nice/system/irq/softirq/iowait/steal per logical CPU)
- Memory:   /proc/meminfo, /proc/sys/vm/overcommit_memory, /proc/sys/fs/file-nr
- PSI:      /proc/pressure/{cpu,memory,io,irq} (real kernel stall accounting)
- Load:     /proc/loadavg (real kernel load average, includes D-state tasks)
- Disk:     /proc/diskstats (real per-device await and %util), statvfs on local mounts
- Network:  /proc/net/dev, /sys/class/net, /proc/net/snmp (real TCP retransmissions)
- Sockets:  NETLINK_SOCK_DIAG inet_diag dump with tcp_info (real per-socket RTT,
            send-queue bytes, retransmits); owning PID resolved via /proc/<pid>/fd
- Procs:    /proc/<pid>/stat and /proc/<pid>/statm

Where a Windows field has no exact Linux counterpart the nearest *semantic* equivalent
is used and recorded in ``platform_info()["provenance"]`` so consumers can tell a
measured value from a derived or proxy one. The mapping rationale is in
``docs/LINUX_PORT.md``.

Boundary policy: kernel files are a trusted local source, but they vary by kernel
version and configuration. A file that is absent because the feature is not built in
(e.g. /proc/pressure/irq, cpufreq) is *contained*: the value falls back to a documented
proxy and its provenance says so. A process or socket that disappears between listing
and reading is expected churn and is skipped.
"""

from __future__ import annotations

import os
import platform
try:
    import pwd
except ImportError:
    pwd = None  # type: ignore[assignment]
import re
import socket
import struct
import time
from collections import deque
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Set, Tuple

from .collector import HostTelemetryCollector
from .pcp_catalog import resolve_late_names, socket_attribution

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Linux TCP state numbers (include/net/tcp_states.h) mapped to the labels the
#: Windows backend already uses, so state_counts keys are identical on both OSes.
LINUX_TCP_STATES: Dict[int, str] = {
    1: "ESTAB",
    2: "SYN-SENT",
    3: "SYN-RCVD",
    4: "FIN-WAIT-1",
    5: "FIN-WAIT-2",
    6: "TIME-WAIT",
    7: "CLOSED",
    8: "CLOSE-WAIT",
    9: "LAST-ACK",
    10: "LISTEN",
    11: "CLOSING",
    12: "NEW-SYN-RECV",
}

#: Filesystems that live on local block storage (the Linux analogue of DRIVE_FIXED).
#: Network, pseudo, overlay and WSL drvfs (9p) mounts are excluded: statvfs on them can
#: block, and their capacity is not this host's storage headroom.
LOCAL_FS_TYPES = frozenset(
    {
        "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "bcachefs", "jfs",
        "reiserfs", "vfat", "exfat", "ntfs", "ntfs3", "fuseblk",
    }
)

_IFF_UP = 0x1  # linux/if.h: interface administratively up
_SECTOR_BYTES = 512  # /proc/diskstats always counts 512-byte sectors
_MIB = 1024.0 * 1024.0
_GIB = 1024.0 ** 3

# Netlink sock_diag (linux/sock_diag.h, linux/inet_diag.h)
_NETLINK_SOCK_DIAG = 4
_SOCK_DIAG_BY_FAMILY = 20
_NLM_F_REQUEST = 0x1
_NLM_F_DUMP = 0x300
_NLMSG_ERROR = 2
_NLMSG_DONE = 3
_INET_DIAG_INFO = 2
_NLMSG_HDR = struct.Struct("=IHHII")
_INET_DIAG_MSG_LEN = 72
_TCPI_RTT_OFFSET = 68  # struct tcp_info: __u32 tcpi_rtt (usec)
_TCPI_TOTAL_RETRANS_OFFSET = 100  # struct tcp_info: __u32 tcpi_total_retrans


# ---------------------------------------------------------------------------
# Pure parsers (no I/O; unit-tested against captured kernel text)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CpuTimes:
    """Cumulative CPU time for one /proc/stat line, in USER_HZ ticks."""

    user: int
    nice: int
    system: int
    idle: int
    iowait: int
    irq: int
    softirq: int
    steal: int

    @property
    def total(self) -> int:
        """All accounted time. guest/guest_nice are already included in user/nice."""
        return (
            self.user + self.nice + self.system + self.idle
            + self.iowait + self.irq + self.softirq + self.steal
        )


def parse_proc_stat(text: str) -> Tuple[CpuTimes, List[CpuTimes]]:
    """Parse /proc/stat into the aggregate ``cpu`` line and the per-CPU ``cpuN`` lines.

    Raises ValueError if the aggregate line is missing: without it nothing about CPU can
    be reported, so this fails fast rather than reporting an idle host.
    """
    aggregate: Optional[CpuTimes] = None
    per_cpu: List[CpuTimes] = []
    for line in text.splitlines():
        if not line.startswith("cpu"):
            continue
        parts = line.split()
        vals = [int(v) for v in parts[1:9]] + [0] * max(0, 8 - len(parts[1:9]))
        times = CpuTimes(*vals[:8])
        if parts[0] == "cpu":
            aggregate = times
        else:
            per_cpu.append(times)
    if aggregate is None:
        raise ValueError("/proc/stat has no aggregate 'cpu' line")
    return aggregate, per_cpu


def parse_meminfo(text: str) -> Dict[str, int]:
    """Parse /proc/meminfo into a field -> bytes mapping (``kB`` values are scaled)."""
    out: Dict[str, int] = {}
    for line in text.splitlines():
        key, _, rest = line.partition(":")
        fields = rest.split()
        if not fields:
            continue
        value = int(fields[0])
        if len(fields) > 1 and fields[1] == "kB":
            value *= 1024
        out[key.strip()] = value
    return out


def parse_pressure(text: str) -> Dict[str, Tuple[float, float, float, int]]:
    """Parse one /proc/pressure/<resource> file.

    Returns ``{"some"|"full": (avg10, avg60, avg300, total_usec)}``.
    """
    out: Dict[str, Tuple[float, float, float, int]] = {}
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        kv = dict(p.split("=", 1) for p in parts[1:])
        out[parts[0]] = (float(kv["avg10"]), float(kv["avg60"]), float(kv["avg300"]), int(kv["total"]))
    return out


@dataclass(frozen=True)
class DiskCounters:
    """Cumulative /proc/diskstats counters for one block device."""

    reads: int
    read_sectors: int
    read_ms: int
    writes: int
    write_sectors: int
    write_ms: int
    io_ticks_ms: int


def parse_diskstats(text: str) -> Dict[str, DiskCounters]:
    """Parse /proc/diskstats into device name -> cumulative counters."""
    out: Dict[str, DiskCounters] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 14:
            continue
        f = [int(v) for v in parts[3:14]]
        out[parts[2]] = DiskCounters(
            reads=f[0], read_sectors=f[2], read_ms=f[3],
            writes=f[4], write_sectors=f[6], write_ms=f[7],
            io_ticks_ms=f[9],
        )
    return out


def parse_net_dev(text: str) -> Dict[str, Tuple[int, int, int]]:
    """Parse /proc/net/dev into interface -> (rx_bytes, tx_bytes, rx_drop + tx_drop)."""
    out: Dict[str, Tuple[int, int, int]] = {}
    for line in text.splitlines()[2:]:
        name, _, rest = line.partition(":")
        f = rest.split()
        if len(f) < 12:
            continue
        out[name.strip()] = (int(f[0]), int(f[8]), int(f[3]) + int(f[11]))
    return out


def parse_snmp_tcp(text: str) -> Dict[str, int]:
    """Parse the ``Tcp:`` header/value line pair of /proc/net/snmp."""
    rows = [line.split()[1:] for line in text.splitlines() if line.startswith("Tcp:")]
    if len(rows) < 2:
        raise ValueError("/proc/net/snmp has no Tcp: header/value pair")
    return {k: int(v) for k, v in zip(rows[0], rows[1])}


def parse_proc_pid_stat(text: str) -> Tuple[str, int, int, int]:
    """Parse /proc/<pid>/stat into (comm, utime+stime ticks, minflt+majflt, num_threads).

    ``comm`` may itself contain spaces and parentheses, so it is delimited by the first
    '(' and the *last* ')'.
    """
    lpar = text.index("(")
    rpar = text.rindex(")")
    comm = text[lpar + 1 : rpar]
    rest = text[rpar + 2 :].split()  # rest[0] is field 3 (state)
    minflt, majflt = int(rest[7]), int(rest[9])
    utime, stime = int(rest[11]), int(rest[12])
    threads = int(rest[17])
    return comm, utime + stime, minflt + majflt, threads


_INTERPRETERS = re.compile(r"^(python[0-9.]*|pypy[0-9.]*|node|perl|ruby|java|bash|sh|php[0-9.]*)$")
_NAME_MAX = 40


def socket_owner_hidden(
    pid: int,
    sock_uid: int,
    inode: int,
    denied_uids: Set[int],
    *,
    hidepid_active: bool = False,
    self_uid: Optional[int] = None,
) -> bool:
    """Whether the OS hid a socket's owning process from this collector.

    A socket's owner is found by matching its inode in ``/proc/<pid>/fd``. ``denied_uids`` are
    the uids of processes whose ``fd`` directory this collector was refused (PermissionError,
    as measured by :func:`scan_socket_owners`): other users' processes when unprivileged, and
    also processes of our own uid that are non-dumpable or carry file capabilities. An
    unmatched socket is hidden when a process of its uid refused us; when nothing of that uid
    was refused (running as root or with CAP_DAC_READ_SEARCH, say), it is genuinely
    unattributed. A socket with inode 0 is held by no process (a connection still waiting in a
    listener's accept queue, or a socket the kernel owns): never hidden, and counted as
    ``unowned`` by :func:`~host_stats.pcp_catalog.socket_attribution`.

    When ``/proc`` is mounted with ``hidepid=1|2|invisible`` or ``subset=pid``
    (``hidepid_active=True``), other users' processes are absent from ``/proc`` instead of
    refusing, so an unmatched socket owned by another uid (`sock_uid != self_uid`) is also
    classified as hidden.
    """
    if pid >= 0 or inode == 0:
        return False
    if sock_uid in denied_uids:
        return True
    if hidepid_active and (self_uid is None or sock_uid != self_uid):
        return True
    return False


def parse_proc_mount_options(mounts_text: str) -> Set[str]:
    """Return the mount options set for the ``/proc`` procfs mount in ``/proc/mounts``."""
    opts: Set[str] = set()
    for line in mounts_text.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[1] == "/proc" and parts[2] == "proc":
            opts.update(o.strip() for o in parts[3].split(",") if o.strip())
    return opts


def proc_hides_pids(options: Set[str]) -> bool:
    """Return True when ``/proc`` mount options hide other users' PIDs (`hidepid` or `subset=pid`)."""
    for opt in options:
        if opt == "subset=pid":
            return True
        if opt.startswith("hidepid="):
            val = opt.split("=", 1)[1].lower()
            if val not in ("0", "off", "noaccess"):
                return True
            if val in ("1", "2", "invisible", "noaccess"):
                return True
    return False


def read_process_names(pids: Set[int]) -> Dict[int, str]:
    """Display names of ``pids`` read from /proc now; a process that has exited is left out.

    Used for socket owners the process scan missed (they started after it): the same name as
    the scan would give, from ``stat``'s comm and the command line (:func:`process_display_name`).
    """
    names: Dict[int, str] = {}
    for pid in pids:
        try:
            comm = parse_proc_pid_stat(_read(f"/proc/{pid}/stat"))[0]
        except (OSError, ValueError, IndexError):
            continue  # exited
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as fh:
                comm = process_display_name(fh.read(4096), comm)
        except OSError:
            pass  # exited after stat: keep the name from stat
        names[pid] = comm
    return names


def process_display_name(cmdline: bytes, comm: str) -> str:
    """Readable process name from /proc/<pid>/cmdline (NUL-separated), falling back to comm.

    ``comm`` is truncated to 15 characters and threads can rename it (e.g. Python's
    "MainThread"), so the command line is preferred: the basename of argv[0]; for an
    interpreter, plus the module (``-m mod``) or script it runs. A process that rewrote its
    argv[0] into a title (``sshd: mg [priv]``) keeps that title. Kernel threads have no
    command line and keep ``comm``. The result is at most 40 characters.
    """
    args = [a.decode("utf-8", "replace") for a in cmdline.split(b"\x00") if a]
    if not args:
        return comm[:_NAME_MAX]
    argv0 = args[0]
    if " " in argv0 and "/" not in argv0.split(" ", 1)[0]:
        return argv0[:_NAME_MAX]
    base = os.path.basename(argv0.split(" ", 1)[0]) or comm
    if _INTERPRETERS.match(base):
        rest = args[1:]
        if "-m" in rest and rest.index("-m") + 1 < len(rest):
            return f"{base} {rest[rest.index('-m') + 1]}"[:_NAME_MAX]
        target = next((a for a in rest if not a.startswith("-")), None)
        if target:
            return f"{base} {os.path.basename(target)}"[:_NAME_MAX]
    return base[:_NAME_MAX]


RETRANS_WINDOW_S = 60.0


@dataclass(frozen=True)
class RetransRate:
    """System-wide TCP retransmissions: the count since the previous sample, and the window's ratio.

    ``pct`` is retransmitted segments as % of segments sent, and ``out_segs_per_s`` the send rate,
    both over up to the last :data:`RETRANS_WINDOW_S` seconds; each is None when no earlier
    sample falls in the window (the first sample, or the first after a gap of more than 60 s).
    """

    delta: int
    pct: Optional[float]
    out_segs_per_s: Optional[float]


def windowed_retrans(window: deque[Tuple[float, int, int]], now: float, retrans: int, out: int) -> RetransRate:
    """Add one ``/proc/net/snmp`` reading to ``window`` and rate it against the window's oldest one.

    ``window`` holds (monotonic seconds, RetransSegs, OutSegs) readings, oldest first; readings older
    than :data:`RETRANS_WINDOW_S` before ``now`` are dropped. A counter that went backwards (a
    reset) counts as zero. With no segment sent in the window the ratio is 0.0 when none was
    retransmitted and 100.0 when some were (every segment that left was a retransmission).
    """
    previous = window[-1] if window else None
    while window and now - window[0][0] > RETRANS_WINDOW_S:
        window.popleft()
    base = window[0] if window else None
    window.append((now, retrans, out))
    delta = max(0, retrans - previous[1]) if previous is not None else 0
    if base is None or now <= base[0]:
        return RetransRate(delta, None, None)
    d_retrans = max(0, retrans - base[1])
    d_out = max(0, out - base[2])
    if d_out:
        pct = round(d_retrans * 100.0 / d_out, 2)
    else:
        pct = 100.0 if d_retrans else 0.0
    return RetransRate(delta, pct, round(d_out / (now - base[0]), 1))


def optional_percentile(values: Sequence[float], pct: float) -> Optional[float]:
    """Nearest-rank percentile of ``values`` rounded to 0.1, or None when there are none."""
    return round(nearest_rank_percentile(values, pct), 1) if values else None


def nearest_rank_percentile(values: Sequence[float], pct: float) -> float:
    """Nearest-rank percentile of ``values`` (0 < pct <= 100); 0.0 for an empty input."""
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(1, int(-(-pct * len(ordered) // 100)))  # ceil(pct/100 * n)
    return ordered[min(len(ordered), rank) - 1]


@dataclass(frozen=True)
class TcpSocket:
    """One TCP socket from an inet_diag dump."""

    state: str
    local: str
    remote: str
    send_queue_bytes: int
    uid: int
    inode: int
    rtt_ms: Optional[float]
    total_retrans: Optional[int]


def _fmt_endpoint(family: int, raw_addr: bytes, port: int) -> str:
    if family == socket.AF_INET:
        return f"{socket.inet_ntop(socket.AF_INET, raw_addr[:4])}:{port}"
    return f"[{socket.inet_ntop(socket.AF_INET6, raw_addr[:16])}]:{port}"


def parse_inet_diag_msg(msg: bytes) -> TcpSocket:
    """Decode one ``struct inet_diag_msg`` (+ optional INET_DIAG_INFO tcp_info attribute)."""
    family, state, _timer, _retrans = struct.unpack_from("=BBBB", msg, 0)
    sport, dport = struct.unpack_from(">HH", msg, 4)
    src, dst = msg[8:24], msg[24:40]
    _expires, _rqueue, wqueue, uid, inode = struct.unpack_from("=IIIII", msg, 52)

    rtt_ms: Optional[float] = None
    total_retrans: Optional[int] = None
    off = _INET_DIAG_MSG_LEN
    while off + 4 <= len(msg):
        rta_len, rta_type = struct.unpack_from("=HH", msg, off)
        if rta_len < 4:
            break
        if rta_type == _INET_DIAG_INFO:
            info = msg[off + 4 : off + rta_len]
            if len(info) >= _TCPI_RTT_OFFSET + 4:
                rtt_ms = round(struct.unpack_from("=I", info, _TCPI_RTT_OFFSET)[0] / 1000.0, 3)
            if len(info) >= _TCPI_TOTAL_RETRANS_OFFSET + 4:
                total_retrans = struct.unpack_from("=I", info, _TCPI_TOTAL_RETRANS_OFFSET)[0]
        off += (rta_len + 3) & ~3

    return TcpSocket(
        state=LINUX_TCP_STATES.get(state, f"ST-{state}"),
        local=_fmt_endpoint(family, src, sport),
        remote=_fmt_endpoint(family, dst, dport),
        send_queue_bytes=wqueue,
        uid=uid,
        inode=inode,
        rtt_ms=rtt_ms,
        total_retrans=total_retrans,
    )


def parse_proc_net_tcp(text: str, family: int) -> List[TcpSocket]:
    """Parse /proc/net/tcp or tcp6 (fallback when sock_diag is unavailable; no RTT)."""
    out: List[TcpSocket] = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) < 10:
            continue
        (laddr, lport), (raddr, rport) = (x.split(":") for x in (f[1], f[2]))

        def _addr(hexaddr: str) -> bytes:
            raw = bytes.fromhex(hexaddr)
            # The kernel prints each 32-bit word in host (little-endian) order.
            return b"".join(raw[i : i + 4][::-1] for i in range(0, len(raw), 4))

        tx_queue = int(f[4].split(":")[0], 16)
        out.append(
            TcpSocket(
                state=LINUX_TCP_STATES.get(int(f[3], 16), f"ST-{f[3]}"),
                local=_fmt_endpoint(family, _addr(laddr), int(lport, 16)),
                remote=_fmt_endpoint(family, _addr(raddr), int(rport, 16)),
                send_queue_bytes=tx_queue,
                uid=int(f[7]),
                inode=int(f[9]),
                rtt_ms=None,
                total_retrans=None,
            )
        )
    return out


# ---------------------------------------------------------------------------
# Kernel readers (thin I/O wrappers)
# ---------------------------------------------------------------------------


def _read(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()


def _read_optional(path: str) -> Optional[str]:
    """Read a kernel file whose absence means 'feature not built in' (contained)."""
    try:
        return _read(path).strip()
    except OSError:
        return None


def sock_diag_dump(family: int) -> List[TcpSocket]:
    """Dump every TCP socket of ``family`` via NETLINK_SOCK_DIAG, with tcp_info.

    Unprivileged users can dump all sockets (uid and inode included); only the PID owning
    each socket requires visibility of /proc/<pid>/fd, which is resolved separately.
    Raises OSError if the netlink request fails.
    """
    req = struct.pack("=BBBBI", family, socket.IPPROTO_TCP, 1 << (_INET_DIAG_INFO - 1), 0, 0xFFFFFFFF)
    req += b"\x00" * 48  # struct inet_diag_sockid: wildcard
    hdr = _NLMSG_HDR.pack(_NLMSG_HDR.size + len(req), _SOCK_DIAG_BY_FAMILY, _NLM_F_REQUEST | _NLM_F_DUMP, 1, 0)
    sockets_out: List[TcpSocket] = []
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, _NETLINK_SOCK_DIAG) as nl:
        nl.settimeout(2.0)
        nl.send(hdr + req)
        while True:
            data = nl.recv(1 << 17)
            if not data:
                raise OSError("sock_diag: netlink socket closed before NLMSG_DONE")
            off = 0
            while off + _NLMSG_HDR.size <= len(data):
                ln, typ, _flags, _seq, _pid = _NLMSG_HDR.unpack_from(data, off)
                if ln < _NLMSG_HDR.size:
                    raise OSError(f"sock_diag: malformed netlink message length {ln}")
                if typ == _NLMSG_DONE:
                    return sockets_out
                if typ == _NLMSG_ERROR:
                    err = struct.unpack_from("=i", data, off + _NLMSG_HDR.size)[0]
                    raise OSError(-err, f"sock_diag: {os.strerror(-err)}")
                sockets_out.append(parse_inet_diag_msg(data[off + _NLMSG_HDR.size : off + ln]))
                off += (ln + 3) & ~3


def scan_socket_owners(wanted: Set[int]) -> Tuple[Dict[int, int], Set[int]]:
    """Resolve socket inodes to owning PIDs by scanning /proc/<pid>/fd.

    Returns ``(owners, denied_uids)``: inode -> PID for every wanted inode found, and the uids
    of processes whose ``fd`` directory this collector was refused (PermissionError), which
    :func:`socket_owner_hidden` uses to tell a hidden owner from a missing one. A process that
    exits during the scan is skipped. Stops as soon as every wanted inode is found; the denied
    set is then partial, which does not matter because no wanted socket is unmatched.
    """
    found: Dict[int, int] = {}
    denied: Set[int] = set()
    if not wanted:
        return found, denied
    with os.scandir("/proc") as it:
        for entry in it:
            if not entry.name.isdigit():
                continue
            fd_dir = f"/proc/{entry.name}/fd"
            try:
                fds = os.listdir(fd_dir)
            except PermissionError:
                try:
                    denied.add(entry.stat().st_uid)
                except OSError:
                    pass
                continue
            except OSError:
                continue
            for fd in fds:
                try:
                    link = os.readlink(f"{fd_dir}/{fd}")
                except OSError:
                    continue
                if link.startswith("socket:["):
                    inode = int(link[8:-1])
                    if inode in wanted and inode not in found:
                        found[inode] = int(entry.name)
            if len(found) == len(wanted):
                break
    return found, denied


def _username(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


# ---------------------------------------------------------------------------
# Collector
# ---------------------------------------------------------------------------


class LinuxHostTelemetryCollector(HostTelemetryCollector):
    """host_stats collector backed by Linux /proc, /sys and sock_diag.

    Inherits the history rings, rollups, pmie/SLI evaluation and good-minute SLO engine
    from :class:`HostTelemetryCollector` and overrides only the raw kernel queries.
    """

    #: Number of 1-second await samples the temporal disk-latency percentiles span.
    _AWAIT_WINDOW = 60

    def _init_platform(self) -> None:
        _, per_cpu = parse_proc_stat(_read("/proc/stat"))
        self.ncpu = len(per_cpu) or self.ncpu
        self._clk_tck = os.sysconf("SC_CLK_TCK")
        self._page_size = os.sysconf("SC_PAGE_SIZE")
        self._prev_cpu_times: Optional[List[CpuTimes]] = None
        self._prev_disk: Optional[Tuple[float, Dict[str, DiskCounters]]] = None
        self._prev_psi_totals: Optional[Tuple[float, Dict[str, int]]] = None
        self._tcp_snmp_window: deque[Tuple[float, int, int]] = deque()
        self._r_await_window: deque[float] = deque(maxlen=self._AWAIT_WINDOW)
        self._w_await_window: deque[float] = deque(maxlen=self._AWAIT_WINDOW)
        self._physical_disks = self._discover_physical_disks()
        # PSI is used only if the cpu, memory and io pressure files all parse with a "some" line.
        # With psi=0 (or CONFIG_PSI_DEFAULT_DISABLED) reading them fails; a container may mask
        # them to /dev/null (empty) or hide only some. Otherwise the model is used, marked synthesized.
        self._has_kernel_psi = all(
            "some" in parse_pressure(_read_optional(f"/proc/pressure/{res}") or "")
            for res in ("cpu", "memory", "io")
        )
        self._has_irq_psi = _read_optional("/proc/pressure/irq") is not None
        self._sock_diag_error: Optional[str] = None
        self._uid_names: Dict[int, str] = {}
        self._hidepid_active: bool = (os.geteuid() != 0) and proc_hides_pids(
            parse_proc_mount_options(_read_optional("/proc/mounts") or "")
        )

    # -- discovery ---------------------------------------------------------

    @staticmethod
    def _discover_physical_disks() -> List[str]:
        """Whole block devices backed by hardware/virtual hardware (excludes loop, ram,
        zram, dm/md stacks and partitions) so throughput is not double-counted."""
        disks = []
        for name in sorted(os.listdir("/sys/block")):
            if name.startswith(("loop", "ram", "zram")):
                continue
            if os.path.exists(f"/sys/block/{name}/device"):
                disks.append(name)
        return disks

    # -- platform metadata -------------------------------------------------

    def platform_info(self) -> Dict:
        psi_src = "measured: /proc/pressure/*" if self._has_kernel_psi else (
            "synthesized: kernel PSI unavailable (CONFIG_PSI=n or psi=0), Windows-style model used"
        )
        if not self._has_kernel_psi:
            # Without kernel PSI every PSI value, irq.full included, comes from the model.
            irq_src = "synthesized: kernel PSI unavailable; hottest-core softirq+hardirq share (model)"
        elif self._has_irq_psi:
            irq_src = "measured: /proc/pressure/irq full"
        else:
            irq_src = "proxy: irq+softirq share of CPU time (/proc/pressure/irq absent on this kernel)"
        sock_src = (
            "measured: sock_diag tcp_info"
            if self._sock_diag_error is None
            else f"unavailable: sock_diag failed ({self._sock_diag_error}); /proc/net/tcp has no RTT"
        )
        if getattr(self, "_hidepid_active", False):
            sock_src += "; /proc hidepid active (other-uid sockets marked owner_hidden)"
        return {
            "os": "linux",
            "kernel": platform.release(),
            "elevated": os.geteuid() == 0,
            "overcommit_mode": self._overcommit_mode(),
            "clocksource": _read_optional("/sys/devices/system/clocksource/clocksource0/current_clocksource"),
            "history_prefill": "none: history before the first samples is a gap (null)",
            "provenance": {
                "cpu.dpc_pct": "equivalent: softirq share (/proc/stat), Linux analogue of DPC time",
                "cpu.intr_pct": "equivalent: hardirq share (/proc/stat)",
                "cpu.load": "measured: /proc/loadavg (includes uninterruptible D-state tasks)",
                "cpu.timer_ms": "equivalent: clock_getres(CLOCK_MONOTONIC); hrtimers make this ~1ns",
                "memory.commit_pct": (
                    "measured: Committed_AS / CommitLimit (strict overcommit, enforced)"
                    if self._overcommit_mode() == 2
                    else "equivalent: (RAM in use + swap in use) / (RAM + swap); "
                    "CommitLimit is not enforced in heuristic overcommit mode"
                ),
                "memory.cache_gb": "measured: Buffers + Cached - Shmem (reclaimable page cache)",
                "memory.nonpaged_mb": "equivalent: SUnreclaim (unreclaimable kernel slab)",
                "memory.paged_mb": "equivalent: SReclaimable (reclaimable kernel slab)",
                "memory.handles": "equivalent: allocated file handles (/proc/sys/fs/file-nr)",
                "psi": psi_src,
                "psi.irq.full": irq_src,
                "disk.read_await_ms": "measured: worst physical device read await over the sample (/proc/diskstats)",
                "disk.read_p50_ms": f"derived: temporal P50 of 1s await over the last {self._AWAIT_WINDOW} samples",
                "disk.read_p99_ms": f"derived: temporal P99 of 1s await over the last {self._AWAIT_WINDOW} samples",
                "disk.active_pct": "measured: worst physical device %util (io_ticks)",
                "disk.volumes": "measured: statvfs on local block filesystems (9p/network/overlay excluded)",
                "network.rtt": sock_src,
                "network.sendq": (
                    "measured: sock_diag send-queue bytes"
                    if self._sock_diag_error is None
                    else "measured: /proc/net/tcp tx_queue (sock_diag failed)"
                ),
                "network.retrans_pct": f"measured: RetransSegs / OutSegs over up to the last {RETRANS_WINDOW_S:g} s (/proc/net/snmp)",
                "network.sockets.pid": (
                    "measured: /proc/<pid>/fd (all processes)"
                    if os.geteuid() == 0
                    else (
                        "measured where /proc/<pid>/fd is readable (all with CAP_DAC_READ_SEARCH); a socket "
                        "whose owner refused this collector is marked owner_hidden and shown by owning user"
                    )
                ),
            },
        }

    def _self_rss_bytes(self) -> Optional[int]:
        """This process's resident set size (bytes), from /proc/self/statm."""
        statm = _read_optional("/proc/self/statm")
        return int(statm.split()[1]) * self._page_size if statm else None

    @staticmethod
    def _overcommit_mode() -> int:
        raw = _read_optional("/proc/sys/vm/overcommit_memory")
        return int(raw) if raw is not None and raw.isdigit() else 0

    # -- CPU ---------------------------------------------------------------

    def _query_cpu(self) -> Dict:
        _, per_cpu = parse_proc_stat(_read("/proc/stat"))
        prev = self._prev_cpu_times
        self._prev_cpu_times = per_cpu

        core_pcts: List[float] = []
        core_irq_pcts: List[float] = []
        sums = {"user": 0, "sys": 0, "softirq": 0, "irq": 0, "iowait": 0, "steal": 0, "all": 0}
        if prev is not None and len(prev) == len(per_cpu):
            for p, c in zip(prev, per_cpu):
                d_user = max(0, (c.user + c.nice) - (p.user + p.nice))
                d_irq = max(0, c.irq - p.irq)
                d_soft = max(0, c.softirq - p.softirq)
                d_sys = max(0, c.system - p.system) + d_irq + d_soft
                d_all = max(0, c.total - p.total)
                if d_all > 0:
                    core_pcts.append(round(min(100.0, (d_user + d_sys) * 100.0 / d_all), 1))
                    core_irq_pcts.append(round(min(100.0, (d_irq + d_soft) * 100.0 / d_all), 2))
                else:
                    core_pcts.append(0.0)
                    core_irq_pcts.append(0.0)
                sums["user"] += d_user
                sums["sys"] += d_sys
                sums["softirq"] += d_soft
                sums["irq"] += d_irq
                sums["iowait"] += max(0, c.iowait - p.iowait)
                sums["steal"] += max(0, c.steal - p.steal)
                sums["all"] += d_all
        else:
            core_pcts = [0.0] * len(per_cpu)
            core_irq_pcts = [0.0] * len(per_cpu)

        def pct(key: str, nd: int) -> float:
            return round(sums[key] * 100.0 / sums["all"], nd) if sums["all"] else 0.0

        user_pct, sys_pct = pct("user", 1), pct("sys", 1)
        dpc_pct, intr_pct = pct("softirq", 2), pct("irq", 2)
        freqs, max_mhz = self._cpu_freqs(len(per_cpu))

        # Same percentile semantics as the Windows backend (P99 across cores == hottest core).
        sorted_cores = sorted(core_pcts) or [0.0]
        sorted_irq = sorted(core_irq_pcts) or [0.0]
        return {
            "total_pct": round(min(100.0, user_pct + sys_pct), 1),
            "core_p50_pct": round(sorted_cores[len(sorted_cores) // 2], 1),
            "core_p99_pct": round(sorted_cores[-1], 1),
            "user_pct": user_pct,
            "sys_pct": sys_pct,
            "dpc_pct": dpc_pct,
            "intr_pct": intr_pct,
            "dpc_p50_pct": round(sorted_irq[len(sorted_irq) // 2], 2),
            "dpc_p99_pct": round(max(sorted_irq[-1], dpc_pct + intr_pct), 2),
            "iowait_pct": pct("iowait", 2),
            "steal_pct": pct("steal", 2),
            "cores": core_pcts,
            "freqs_mhz": freqs,
            "max_mhz": max_mhz,
            "timer_ms": round(time.clock_getres(time.CLOCK_MONOTONIC) * 1000.0, 9),
            "clocksource": _read_optional("/sys/devices/system/clocksource/clocksource0/current_clocksource") or "unknown",
        }

    @staticmethod
    def _cpu_freqs(ncpu: int) -> Tuple[List[int], int]:
        """Per-CPU current MHz from cpufreq, else /proc/cpuinfo (VMs often lack cpufreq)."""
        freqs: List[int] = []
        max_khz = 0
        for i in range(ncpu):
            cur = _read_optional(f"/sys/devices/system/cpu/cpu{i}/cpufreq/scaling_cur_freq")
            if cur is None:
                freqs = []
                break
            freqs.append(int(cur) // 1000)
            mx = _read_optional(f"/sys/devices/system/cpu/cpu{i}/cpufreq/cpuinfo_max_freq")
            max_khz = max(max_khz, int(mx) if mx else 0)
        if freqs:
            return freqs, max_khz // 1000 or max(freqs)
        mhz = [
            int(float(line.split(":", 1)[1]))
            for line in _read("/proc/cpuinfo").splitlines()
            if line.lower().startswith("cpu mhz")
        ]
        mhz = (mhz + [0] * ncpu)[:ncpu]
        return mhz, max(mhz, default=0)

    # -- Memory ------------------------------------------------------------

    def _query_memory(self) -> Dict:
        mi = parse_meminfo(_read("/proc/meminfo"))
        total = mi["MemTotal"]
        avail = mi.get("MemAvailable", mi.get("MemFree", 0))
        used = max(0, total - avail)
        swap_total = mi.get("SwapTotal", 0)
        swap_used = max(0, swap_total - mi.get("SwapFree", 0))

        if self._overcommit_mode() == 2:
            commit, commit_limit = mi.get("Committed_AS", 0), max(1, mi.get("CommitLimit", 1))
        else:
            commit, commit_limit = used + swap_used, max(1, total + swap_total)

        file_nr = (_read_optional("/proc/sys/fs/file-nr") or "0 0 1").split()
        handles, file_max = int(file_nr[0]), max(1, int(file_nr[2]))
        loadavg = _read("/proc/loadavg").split()
        threads = int(loadavg[3].split("/")[1])
        processes = sum(1 for e in os.scandir("/proc") if e.name.isdigit())

        return {
            "total_gb": round(total / _GIB, 1),
            "used_gb": round(used / _GIB, 1),
            "avail_gb": round(avail / _GIB, 1),
            "cache_gb": round(max(0, mi.get("Buffers", 0) + mi.get("Cached", 0) - mi.get("Shmem", 0)) / _GIB, 1),
            "commit_gb": round(commit / _GIB, 1),
            "commit_limit_gb": round(commit_limit / _GIB, 1),
            "nonpaged_mb": round(mi.get("SUnreclaim", 0) / _MIB, 0),
            "paged_mb": round(mi.get("SReclaimable", 0) / _MIB, 0),
            "used_pct": round(used * 100.0 / max(1, total), 1),
            "commit_pct": round(commit * 100.0 / commit_limit, 1),
            "handles": handles,
            "handles_pct": round(handles * 100.0 / file_max, 3),
            "handles_max": file_max,
            "processes": processes,
            "threads": threads,
            "swap_total_gb": round(swap_total / _GIB, 1),
            "swap_used_gb": round(swap_used / _GIB, 1),
            "committed_as_gb": round(mi.get("Committed_AS", 0) / _GIB, 1),
            "overcommit_mode": self._overcommit_mode(),
        }

    # -- Disk, volumes, processes -----------------------------------------

    def _query_disks_and_procs(self) -> Tuple[Dict, Dict]:
        disk = self._query_disk_io()
        disk["volumes"] = self._query_volumes()
        return disk, self._query_processes()

    def _query_disk_io(self) -> Dict:
        now = time.monotonic()
        stats = parse_diskstats(_read("/proc/diskstats"))
        cur = {d: stats[d] for d in self._physical_disks if d in stats}
        prev = self._prev_disk
        self._prev_disk = (now, cur)

        r_mb_s = w_mb_s = 0.0
        r_await = w_await = active = 0.0
        if prev is not None:
            dt = max(0.05, now - prev[0])
            for name, c in cur.items():
                p = prev[1].get(name)
                if p is None:
                    continue
                d_reads, d_writes = c.reads - p.reads, c.writes - p.writes
                r_mb_s += (c.read_sectors - p.read_sectors) * _SECTOR_BYTES / _MIB / dt
                w_mb_s += (c.write_sectors - p.write_sectors) * _SECTOR_BYTES / _MIB / dt
                if d_reads > 0:
                    r_await = max(r_await, (c.read_ms - p.read_ms) / d_reads)
                if d_writes > 0:
                    w_await = max(w_await, (c.write_ms - p.write_ms) / d_writes)
                active = max(active, min(100.0, (c.io_ticks_ms - p.io_ticks_ms) * 100.0 / (dt * 1000.0)))
            if r_await > 0:
                self._r_await_window.append(r_await)
            if w_await > 0:
                self._w_await_window.append(w_await)

        rw, ww = list(self._r_await_window), list(self._w_await_window)
        return {
            "read_mb_s": round(max(0.0, r_mb_s), 2),
            "write_mb_s": round(max(0.0, w_mb_s), 2),
            "read_await_ms": round(r_await, 2),
            "read_p50_ms": round(nearest_rank_percentile(rw, 50), 2),
            "read_p99_ms": round(nearest_rank_percentile(rw, 99), 2),
            "write_await_ms": round(w_await, 2),
            "write_p50_ms": round(nearest_rank_percentile(ww, 50), 2),
            "write_p99_ms": round(nearest_rank_percentile(ww, 99), 2),
            "active_pct": round(active, 1),
            "devices": list(cur),
        }

    @staticmethod
    def _query_volumes() -> List[Dict]:
        """Capacity of each local block filesystem, one entry per backing device."""
        best: Dict[str, Tuple[str, str]] = {}
        for line in _read("/proc/self/mounts").splitlines():
            f = line.split()
            if len(f) < 3 or f[2] not in LOCAL_FS_TYPES:
                continue
            source, mount = f[0], f[1].replace("\\040", " ")
            if source not in best or len(mount) < len(best[source][0]):
                best[source] = (mount, f[2])
        volumes = []
        for mount, fstype in sorted(best.values()):
            try:
                st = os.statvfs(mount)
            except OSError:
                continue
            used = (st.f_blocks - st.f_bfree) * st.f_frsize
            avail = st.f_bavail * st.f_frsize
            total = st.f_blocks * st.f_frsize
            if total <= 0:
                continue
            volumes.append(
                {
                    "mount": mount,
                    "fstype": fstype,
                    "total_gb": round(total / _GIB, 1),
                    "used_gb": round(used / _GIB, 1),
                    "free_gb": round(avail / _GIB, 1),
                    # df semantics: root-reserved blocks are not counted as available.
                    "pct": round(used * 100.0 / max(1, used + avail), 1),
                }
            )
        return volumes

    def _query_processes(self) -> Dict:
        now = time.monotonic()
        dt = max(0.1, now - self._prev_proc_time) if self._prev_proc_time else 1.0
        procs: List[Dict] = []
        pid_map: Dict[int, str] = {}
        new_cpu: Dict[int, int] = {}
        with os.scandir("/proc") as it:
            for entry in it:
                if not entry.name.isdigit():
                    continue
                pid = int(entry.name)
                try:
                    comm, ticks, faults, threads = parse_proc_pid_stat(_read(f"/proc/{pid}/stat"))
                    statm = _read(f"/proc/{pid}/statm").split()
                except (OSError, ValueError, IndexError):
                    continue  # process exited between listing and reading
                try:
                    with open(f"/proc/{pid}/cmdline", "rb") as fh:
                        comm = process_display_name(fh.read(4096), comm)
                except OSError:
                    pass  # process exited: keep the name from stat
                pid_map[pid] = comm
                new_cpu[pid] = ticks
                cpu_pct = 0.0
                if pid in self._prev_proc_cpu:
                    d_ticks = max(0, ticks - self._prev_proc_cpu[pid])
                    cpu_pct = round(min(100.0, (d_ticks / self._clk_tck) * 100.0 / (dt * self.ncpu)), 1)
                resident, shared = int(statm[1]), int(statm[2])
                procs.append(
                    {
                        "pid": pid,
                        "name": comm,
                        "cpu_pct": cpu_pct,
                        "rss_mb": round(resident * self._page_size / _MIB, 1),
                        "private_mb": round(max(0, resident - shared) * self._page_size / _MIB, 1),
                        "page_faults": faults,
                        "threads": threads,
                    }
                )
        self._prev_proc_cpu = new_cpu
        self._prev_proc_time = now
        return {
            "top_cpu": sorted(procs, key=lambda x: (x["cpu_pct"], x["rss_mb"]), reverse=True)[:8],
            "top_mem": sorted(procs, key=lambda x: x["rss_mb"], reverse=True)[:8],
            "pid_map": pid_map,
        }

    # -- Network & sockets -------------------------------------------------

    def _query_network_and_sockets(self, pid_map: Dict[int, str]) -> Dict:
        net = self._query_interfaces()
        net.update(self._query_tcp(pid_map))
        return net

    def _query_interfaces(self) -> Dict:
        counters = parse_net_dev(_read("/proc/net/dev"))
        rx_total = tx_total = 0
        interfaces = []
        for name, (rx, tx, drops) in counters.items():
            # Physical (or hypervisor-presented) NICs only, and only ones that have carried
            # traffic -- the same filter the Windows backend applies to its IF table.
            if name == "lo" or not os.path.exists(f"/sys/class/net/{name}/device") or rx + tx == 0:
                continue
            # Administratively down (IFF_UP clear, e.g. `ip link set X down`) means the NIC
            # is deliberately disabled, not failed: exclude it. Admin-up but operationally
            # down is a genuine link loss and stays in, reported as up=False.
            flags = _read_optional(f"/sys/class/net/{name}/flags")
            if flags is not None and not int(flags, 16) & _IFF_UP:
                continue
            rx_total += rx
            tx_total += tx
            speed = _read_optional(f"/sys/class/net/{name}/speed")
            oper = _read_optional(f"/sys/class/net/{name}/operstate") or "unknown"
            interfaces.append(
                {
                    "name": name,
                    "speed_mbps": int(speed) if speed and speed.lstrip("-").isdigit() and int(speed) > 0 else 0,
                    "mtu": int(_read_optional(f"/sys/class/net/{name}/mtu") or 0),
                    "up": oper in ("up", "unknown"),
                    "drops": drops,
                }
            )

        now = time.monotonic()
        rx_kb_s = tx_kb_s = 0.0
        if self._prev_net_time > 0:
            dt = max(0.1, now - self._prev_net_time)
            p_rx, p_tx = self._prev_net_bytes
            if rx_total >= p_rx:
                rx_kb_s = round((rx_total - p_rx) / 1024.0 / dt, 1)
            if tx_total >= p_tx:
                tx_kb_s = round((tx_total - p_tx) / 1024.0 / dt, 1)
        self._prev_net_time = now
        self._prev_net_bytes = (rx_total, tx_total)
        return {"rx_kb_s": rx_kb_s, "tx_kb_s": tx_kb_s, "interfaces": interfaces[:4]}

    def _dump_tcp(self) -> List[TcpSocket]:
        try:
            socks = sock_diag_dump(socket.AF_INET) + sock_diag_dump(socket.AF_INET6)
            self._sock_diag_error = None
            return socks
        except OSError as exc:
            self._sock_diag_error = str(exc)
        socks = []
        for path, fam in (("/proc/net/tcp", socket.AF_INET), ("/proc/net/tcp6", socket.AF_INET6)):
            text = _read_optional(path)
            if text is not None:
                socks.extend(parse_proc_net_tcp(text, fam))
        return socks

    def _query_tcp(self, pid_map: Dict[int, str]) -> Dict:
        socks = self._dump_tcp()
        state_counts: Dict[str, int] = {"ESTAB": 0, "LISTEN": 0, "TIME-WAIT": 0, "CLOSE-WAIT": 0}
        for s in socks:
            if s.state in state_counts:
                state_counts[s.state] += 1

        live = [s for s in socks if s.state in ("ESTAB", "CLOSE-WAIT")]
        estab = [s for s in live if s.state == "ESTAB"]
        rtts = [s.rtt_ms for s in estab if s.rtt_ms is not None]
        sendqs = [s.send_queue_bytes / 1024.0 for s in estab]

        # Attribution (SLI-B2) is judged over every live socket; the display shows the sockets
        # most likely to be culprits: deepest send queue, then slowest RTT.
        ranked = sorted(live, key=lambda s: (s.send_queue_bytes, s.rtt_ms or 0.0), reverse=True)
        owners, denied_uids = scan_socket_owners({s.inode for s in ranked if s.inode})
        sockets_list = []
        for s in ranked:
            pid = owners.get(s.inode, -1)
            if pid >= 0:
                proc = pid_map.get(pid, f"pid:{pid}")
            elif s.inode == 0:
                proc = "no process (accept queue or kernel)"
            else:
                proc = f"user:{self._uid_names.setdefault(s.uid, _username(s.uid))}"
            sockets_list.append(
                {
                    "pid": pid,
                    "process": proc,
                    "owner_hidden": socket_owner_hidden(
                        pid,
                        s.uid,
                        s.inode,
                        denied_uids,
                        hidepid_active=getattr(self, "_hidepid_active", False),
                        self_uid=os.geteuid(),
                    ),
                    "unowned": s.inode == 0,
                    "local": s.local,
                    "remote": s.remote,
                    "state": s.state,
                    "rtt_ms": round(s.rtt_ms, 2) if s.rtt_ms is not None else None,
                    "sendq_kb": round(s.send_queue_bytes / 1024.0, 1) if s.state == "ESTAB" else 0.0,
                    "retrans": s.total_retrans or 0,
                }
            )

        # Owners that started after the process scan get their names now (else "pid:N").
        names = resolve_late_names(sockets_list, pid_map, read_process_names)
        snmp = parse_snmp_tcp(_read("/proc/net/snmp"))
        retrans = windowed_retrans(
            self._tcp_snmp_window, time.monotonic(), snmp.get("RetransSegs", 0), snmp.get("OutSegs", 0)
        )
        sendq_p99 = round(nearest_rank_percentile(sendqs, 99), 1)
        return {
            # None, not 0.0, when no RTT was read: the /proc/net/tcp fallback has no RTT, and with
            # no established socket there is none to rank. Histories then hold a gap.
            "rtt_p50_ms": optional_percentile(rtts, 50),
            "rtt_p95_ms": optional_percentile(rtts, 95),
            "rtt_p99_ms": optional_percentile(rtts, 99),
            "sendq_p50_kb": round(nearest_rank_percentile(sendqs, 50), 1),
            "sendq_p99_kb": sendq_p99,
            "sendq_max_kb": round(max(sendqs, default=0.0), 1),
            "retrans_delta": retrans.delta,
            # SLI-A7 judges the ratio over the window, and only above a send-rate floor.
            "retrans_pct": retrans.pct,
            "out_segs_per_s": retrans.out_segs_per_s,
            "state_counts": state_counts,
            "attribution": socket_attribution(sockets_list, set(names)),
            "sockets": sockets_list[:8],
        }

    # -- PSI & load --------------------------------------------------------

    _PSI_KEYS: Tuple[Tuple[str, str, str], ...] = (
        ("cpu.some", "cpu", "some"),
        ("memory.some", "memory", "some"),
        ("memory.full", "memory", "full"),
        ("io.some", "io", "some"),
        ("io.full", "io", "full"),
        ("irq.full", "irq", "full"),
    )

    def _update_psi_and_load(self, cpu: Dict, mem: Dict, disk: Dict) -> Dict[str, float]:
        if not self._has_kernel_psi:
            samples = self._synthesized_psi_and_load(cpu, mem, disk)
            self._apply_loadavg()
            return samples

        now = time.monotonic()
        files = {res: parse_pressure(_read_optional(f"/proc/pressure/{res}") or "") for res in ("cpu", "memory", "io", "irq")}
        totals: Dict[str, int] = {}
        samples: Dict[str, float] = {}
        prev = self._prev_psi_totals
        for key, res, kind in self._PSI_KEYS:
            row = files.get(res, {}).get(kind)
            if row is None:
                continue
            avg10, avg60, avg300, total = row
            self.psi[key] = [avg10, avg60, avg300]
            totals[key] = total
            inst = 0.0
            if prev is not None and key in prev[1]:
                dt = max(0.05, now - prev[0])
                inst = max(0.0, (total - prev[1][key]) / (dt * 1e6) * 100.0)
            samples[key] = round(min(100.0, inst), 2)
        self._prev_psi_totals = (now, totals)

        if "irq.full" not in samples:
            # Proxy: share of CPU time stolen by hard+soft interrupts, smoothed with the
            # same 10s/60s/300s EWMA constants the kernel uses for its averages.
            inst = round(min(100.0, cpu["dpc_pct"] + cpu["intr_pct"]), 2)
            alphas = [1.0 - pow(2.718281828459045, -1.0 / w) for w in (10.0, 60.0, 300.0)]
            self.psi["irq.full"] = [
                round(v * (1.0 - a) + inst * a, 2) for v, a in zip(self.psi["irq.full"], alphas)
            ]
            samples["irq.full"] = inst

        self._apply_loadavg()
        return samples

    def _apply_loadavg(self) -> None:
        one, five, fifteen = (float(v) for v in _read("/proc/loadavg").split()[:3])
        self.load_1m, self.load_5m, self.load_15m = one, five, fifteen


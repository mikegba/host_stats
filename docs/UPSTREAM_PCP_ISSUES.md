# Draft issues for performancecopilot/pcp

Two PCP defects found while porting host_stats to Linux. They are drafted here for the owner
to file. Evidence was captured on 2026-12-10 with PCP 7.1.1, Linux 6.6 (WSL2), 20 CPUs.

---

## 1. pmproxy truncates chunked `/metrics` responses when the client sends `Connection: close`

**Summary.** With `Transfer-Encoding: chunked`, pmproxy closes the connection after the first
chunk when the request carries `Connection: close`. The response is cut short, and the
terminating zero-length chunk is never sent. Keep-alive clients get the full response.

**Reproduce.** Any metric whose `/metrics` output exceeds one chunk (here about 4 KB: a per-CPU
metric on a 20-CPU host):

```
U='http://127.0.0.1:44322/metrics?names=kernel.percpu.cpu.user'
curl -s --raw -H 'Connection: keep-alive' -o /dev/null -w '%{size_download}\n' "$U"; echo "rc=$?"
curl -s --raw -H 'Connection: close'      -o /dev/null -w '%{size_download}\n' "$U"; echo "rc=$?"
```

**Observed** (PCP 7.1.1, 2026-12-10; the byte counts vary with the metric values):

```
4370
rc=0
4150
rc=18
```

The keep-alive request receives every chunk and the zero-length terminator (curl exit 0). The
`Connection: close` request stops after the first chunk; curl exit 18 is "partial file".

**Impact.** Clients that send `Connection: close` get truncated metrics, and some report an
error. Python's `urllib` always does (`http.client.IncompleteRead`): host_stats's own pmproxy
bridge hit this once its `/pmapi/fetch` reply grew past one chunk, and now uses `http.client`
without the header. Prometheus keeps connections alive and is unaffected.

**Expected.** The full chunked body, including the terminating chunk, before the connection is
closed.

---

## 2. `vfs.files.max` is a 32-bit metric and reads -1 when `fs.file-max` is LONG_MAX

**Summary.** On systemd hosts `fs.file-max` is LONG_MAX (2^63 - 1), meaning no system-wide
limit: systemd's PID 1 raises it at boot (`bump_file_max_and_nr_open`; the kernel's own default
is sized from RAM). The reference host has no `sysctl.d` entry for it, runs systemd 259, and
reads 9223372036854775807. pmdalinux exports `vfs.files.max` as a 32-bit signed int, so the value wraps
to -1. Consumers computing `vfs.files.count / vfs.files.max` get a negative or huge percentage.

**Reproduce.**

```
pminfo -d vfs.files.max | grep 'Data Type'
pminfo -f vfs.files.max
cut -f3 /proc/sys/fs/file-nr
```

**Observed.**

```
    Data Type: 32-bit int  InDom: PM_INDOM_NULL 0xffffffff
    value -1
9223372036854775807
```

**Expected.** A 64-bit type, or a documented sentinel for "unlimited". host_stats currently treats `vfs.files.max <= 0` as "no
ceiling" (`grafana/linux_rules.py`, `grafana/linux_dashboard.py`).

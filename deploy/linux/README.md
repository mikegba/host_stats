# Starting host_stats automatically on Linux

[`host-stats.service`](host-stats.service) runs the `host_stats` web server as a systemd user service. It serves
both apps on `http://127.0.0.1:8765` (`/` and `/slo`), starts when your systemd user instance starts, and restarts if
the server fails.

## Requirements

- systemd as the init system. On WSL2 this means `systemd=true` under `[boot]` in `/etc/wsl.conf`.
- Lingering enabled for your user, so that your systemd user instance starts at boot rather than at your first login.
  Check it with `loginctl show-user "$USER" -p Linger`, and turn it on with `loginctl enable-linger "$USER"`.
- `/usr/bin/python3`, version 3.12 or later. `host_stats` uses only the standard library.

## Install

The service runs the checkout at `~/.local/share/host-stats/app`. Use a separate checkout, not the one you develop in,
so that a branch switch or an unfinished edit never reaches the running dashboards. Either clone the repository there:

```bash
git clone https://github.com/mikegba/host_stats.git ~/.local/share/host-stats/app
```

or, from an existing clone, add a worktree fixed at the commit you want to run:

```bash
git worktree add --detach ~/.local/share/host-stats/app main
```

Then install and start the unit:

```bash
mkdir -p ~/.config/systemd/user
cp deploy/linux/host-stats.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now host-stats.service
```

Check that it is serving:

```bash
systemctl --user status host-stats.service
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8765/api/stats   # 200
```

## Operate

- Logs: `journalctl --user -u host-stats.service`.
- Run a different commit: move the checkout to it (for example `git -C ~/.local/share/host-stats/app checkout --detach <commit>`),
  then run `systemctl --user restart host-stats.service`.
- Stop it and keep it from starting at boot: `systemctl --user disable --now host-stats.service`.

The SLO history is held in memory. A restart, or a reboot, starts the 24-hour window empty, and the Unknown Share reads
high until the window has filled.

## WSL2

Systemd starts the service when the WSL2 distribution starts. Windows does not start the distribution at sign-in by
itself: it starts when something first runs in it, such as a terminal.

With `networkingMode=mirrored` in `.wslconfig`, a Windows browser reaches the dashboards at `http://127.0.0.1:8765/`.
Under the default NAT mode, WSL's localhost forwarding normally provides the same access.

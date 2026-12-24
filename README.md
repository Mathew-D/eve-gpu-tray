# EVE GPU Tray

A lightweight system-tray monitor for **per-client GPU utilization** in
[EVE Online](https://www.eveonline.com). Built in Rust with
[`ksni`](https://crates.io/crates/ksni) (StatusNotifierItem / KDE tray spec),
packaged with a Nix flake.

It watches every running `exefile.exe` EVE client and shows each client's GPU
engine usage in the tray tooltip, plus a color-coded icon:

- **Green** — all clients cool
- **Orange** — unauthenticated, poll failing, or no data
- **Red** — a client is hot (≥30% GFX, dominant, sustained)
- **Blue** — idle (no EVE clients)

A desktop notification fires when a client stays hot.

## Features

- Per-client GFX engine %, refreshed every ~4s
- Character/account names decoded from the `/ssoToken` JWT in each client's
  cmdline — tokens are read in memory only, never logged or stored
- Optional `~/.config/eve-gpu-poll/account-map` file for account → character
  name aliases (`account=name`, `#` comments allowed)
- Hot threshold configurable via the tray menu (popup entry, saved to
  `~/.config/eve-gpu-poll/config`), the config file directly
  (`hot_threshold=30`), or the `EVE_GPU_HOT_THRESHOLD` env var
- Notification timeout configurable the same way (`notify_timeout=10`
  seconds, `EVE_GPU_NOTIFY_TIMEOUT` env var, tray menu popup)
- Version shown at the top of the tray menu
- Whole-GPU busy % from `/sys/class/drm` (works unprivileged)
- "Run diagnostic (15s)" menu item runs a full capture via the bundled
  Python script and shows the report in `zenity`
- "Quit" menu item

## Privilege model

Everything is in-process — no Python in the poll path.

- **Unprivileged (default):** tray icon, overall GPU busy %, client names.
  Per-client GFX% shows `—`.
- **Privileged:** on first detection of EVE clients, the tray re-executes
  *itself* as `eve-gpu-tray --serve` via `pkexec` (native polkit prompt) or
  `sudo -n` fallback. The child reads `/proc/<pid>/fdinfo` engine counters
  (requires root because of `ptrace_scope`/`hidepid` restrictions) and
  answers sample requests on stdin. One authentication covers the session;
  if the child dies it's respawned after a 60s cooldown.

## Requirements

- Linux with an AMD GPU (`amdgpu` driver) — sysfs counters used
- A StatusNotifierItem host (KDE Plasma, GNOME with AppIndicator extension,
  Waybar, etc.)
- Optional: `pkexec`/`sudo` for per-client stats, `zenity` for diagnostic
  report window, `notify-send` for notifications

## Install

### Nix (recommended)

```sh
nix build .            # builds the package
./result/bin/eve-gpu-tray
```

Or add it to your system/home config as a package and autostart it.

### Manual

```sh
cargo build --release
./target/release/eve-gpu-tray
```

The diagnostic capture needs the Python scripts on disk; set
`EVE_GPU_HOME` to the `scripts/` directory, or keep them next to the binary.

### Autostart (example)

```ini
# ~/.config/autostart/eve-gpu-tray.desktop
[Desktop Entry]
Type=Application
Name=EVE GPU Tray
Exec=/path/to/eve-gpu-tray
X-GNOME-Autostart-enabled=true
```

## Usage

Run `eve-gpu-tray` in your session. Click the tray icon to run the 15s
diagnostic capture; right-click for the menu: version label, "Run
diagnostic", "Hot threshold" and "Notify timeout" (popups to set the
red/notify % and notification display time), and "Quit".

### CLI modes

| Command | Description |
| --- | --- |
| `eve-gpu-tray` | Run the tray app |
| `eve-gpu-tray --clients` | Print detected EVE client PIDs and names |
| `eve-gpu-tray --sample <pid>... [--pdev BDF]` | One-shot privileged sampler |
| `eve-gpu-tray --serve` | Persistent privileged sampler (stdin protocol) |

## Debugging

Logs are appended to `$XDG_RUNTIME_DIR/eve-gpu-tray.log`
(`/tmp/eve-gpu-tray.log` fallback). Diagnostic captures are saved to
`$XDG_RUNTIME_DIR/eve-gpu-captures.log`.

## License

MIT — see [LICENSE](LICENSE).

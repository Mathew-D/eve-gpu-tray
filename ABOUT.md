About eve-gpu-tray
==================

EVE GPU Tray is a lightweight system-tray monitor for per-client GPU
utilization in EVE Online.

eve-gpu-tray watches every running EVE client (exefile.exe) and shows each
client's GPU engine usage and VRAM in the tray tooltip, with a color-coded
icon: green when everything is cool, orange when it needs attention
(unauthenticated or poll failing), red when a toon is running hot
(>=30% GFX), and blue when idle. A desktop notification fires when a client
stays hot.

How it works
------------

- Written in Rust using ksni (StatusNotifierItem / KDE tray protocol).
- Client detection and character names come from /proc scanning: the
  /ssoToken JWT in each client's command line is decoded in memory only --
  tokens are never logged or stored.
- Overall GPU busy % is read from /sys/class/drm (amdgpu) without privileges.
- Per-client engine counters require root, so when authenticated the tray
  re-executes itself as `eve-gpu-tray --serve` via pkexec (polkit) or sudo,
  reading /proc/<pid>/fdinfo drm-engine-gfx counters.

Optional extras
---------------

- Account -> character aliases via ~/.config/eve-gpu-poll/account-map
- A 15-second full diagnostic capture (Python script) from the tray menu,
  displayed in zenity.

Version 1.0.0
Author: Mathew-D
License: MIT
Repository: eve-gpu-tray

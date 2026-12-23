#!/usr/bin/env python3
"""
eve-gpu-poll.py - One-shot per-client GFX% sampler for EVE Online (exefile.exe).

Prints one TSV line per client:  NAME<TAB>GFX_PERCENT<TAB>VRAM_MIB<TAB>PID
plus a final "GPU<TAB>busy_percent" device line. Prints nothing when no
EVE clients are running.

Character names come from the ssoToken JWT "name" claim mapped through
~/.config/eve-gpu-poll/account-map (lines: account=Character Name).
Tokens are read in memory only and never printed or stored.

Intended to run via sudo (installed root-owned at
/usr/local/libexec/eve-gpu-poll.py) because yama.ptrace_scope=1 blocks
/proc/<pid>/fdinfo access to non-descendant processes.
"""

import base64
import glob
import json
import os
import time

SAMPLE_INTERVAL = 1.25  # seconds between the two fdinfo snapshots


def _account_map_file():
    # Under sudo, ~ expands to /root - resolve the invoking user's home via
    # SUDO_UID so the map is still found.
    sudo_uid = os.environ.get("SUDO_UID")
    if sudo_uid:
        try:
            import pwd
            home = pwd.getpwuid(int(sudo_uid)).pw_dir
            return os.path.join(home, ".config/eve-gpu-poll/account-map")
        except Exception:
            pass
    return os.path.expanduser("~/.config/eve-gpu-poll/account-map")


def find_eve_pids():
    pids = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        pid = int(name)
        try:
            with open(f"/proc/{pid}/comm", "r", errors="replace") as f:
                if f.read().strip() != "exefile.exe":
                    continue
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                raw = f.read()
        except OSError:
            continue
        if b"exefile.exe" in raw and (
                b"eveonline" in raw.lower() or b"tranquility" in raw.lower()):
            pids.append(pid)
    return pids


def _jwt_account_name(cmdline: bytes):
    for arg in cmdline.split(b"\0"):
        if not arg.startswith(b"/ssoToken="):
            continue
        token = arg.split(b"=", 1)[1].strip()
        parts = token.split(b".")
        if len(parts) != 3:
            continue
        try:
            payload = parts[1] + b"=" * (-len(parts[1]) % 4)
            claims = json.loads(base64.urlsafe_b64decode(payload))
        except Exception:
            return None
        name = claims.get("name")
        return name if isinstance(name, str) else None
    return None


def load_account_map():
    mapping = {}
    try:
        with open(_account_map_file(), "r", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                acct, _, char = line.partition("=")
                mapping[acct.strip()] = char.strip()
    except OSError:
        pass
    return mapping


def client_names(pids):
    """pid -> display name (never exposes tokens)."""
    mapping = load_account_map()
    names = {}
    for pid in pids:
        name = None
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                account = _jwt_account_name(f.read())
            if account:
                name = mapping.get(account, account)
        except OSError:
            pass
        names[pid] = name or f"client-{pid}"
    return names


def _find_gpu_sysfs():
    candidates = []
    for busy in glob.glob("/sys/class/drm/card[0-9]*/device/gpu_busy_percent"):
        dev = os.path.dirname(busy)
        try:
            with open(os.path.join(dev, "uevent"), errors="replace") as f:
                if "DRIVER=amdgpu" in f.read():
                    candidates.append(dev)
        except OSError:
            continue
    candidates.sort()
    return candidates[0] if candidates else None


def _gpu_pdev(dev):
    try:
        with open(os.path.join(dev, "uevent"), errors="replace") as f:
            for line in f:
                if line.startswith("PCI_SLOT_NAME="):
                    return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return None


def _gpu_busy(dev):
    try:
        with open(os.path.join(dev, "gpu_busy_percent")) as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return None


def _amdgpu_fds(pid):
    fd_dir = f"/proc/{pid}/fd"
    try:
        entries = os.listdir(fd_dir)
    except OSError:
        return []
    out = []
    for fd in entries:
        try:
            if "/dev/dri/" in os.readlink(os.path.join(fd_dir, fd)):
                out.append(int(fd))
        except OSError:
            continue
    return out


def _parse_fdinfo(text):
    fields = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, _, rest = line.partition(":")
        key = key.strip()
        if not key.startswith("drm-"):
            continue
        parts = rest.strip().split()
        if parts:
            fields[key] = (parts[0], parts[1] if len(parts) > 1 else None)
    return fields


def _mem_kib(fields, key):
    if key not in fields:
        return 0
    try:
        n = int(fields[key][0])
    except ValueError:
        return 0
    unit = fields[key][1]
    if unit == "MiB":
        n *= 1024
    elif unit == "GiB":
        n *= 1024 * 1024
    elif unit == "B":
        n //= 1024
    return n


def _snapshot(pid, gpu_pdev):
    """Aggregate GFX engine ns and VRAM KiB across this process's DRM fds."""
    gfx_ns = 0
    vram_kib = 0
    seen = set()
    for fd in _amdgpu_fds(pid):
        try:
            with open(f"/proc/{pid}/fdinfo/{fd}", errors="replace") as f:
                fields = _parse_fdinfo(f.read())
        except OSError:
            continue
        if "drm-client-id" not in fields:
            continue
        if gpu_pdev:
            pdev = fields.get("drm-pdev", (None,))[0]
            if pdev is not None and pdev != gpu_pdev:
                continue
        cid = fields["drm-client-id"][0]
        if cid in seen:
            continue
        seen.add(cid)
        eng = fields.get("drm-engine-gfx")
        if eng:
            try:
                gfx_ns += int(eng[0])
            except ValueError:
                pass
        vram_kib += _mem_kib(fields, "drm-total-vram")
    return gfx_ns, vram_kib


def sample():
    """Return (rows, gpu_busy) where rows = [(name, pct, vram_mib, pid)]."""
    pids = find_eve_pids()
    if not pids:
        return [], None
    names = client_names(pids)

    dev = _find_gpu_sysfs()
    pdev = _gpu_pdev(dev) if dev else None

    first = {pid: _snapshot(pid, pdev) for pid in pids}
    t0 = time.monotonic()
    time.sleep(SAMPLE_INTERVAL)
    t1 = time.monotonic()
    dt = t1 - t0

    rows = []
    for pid in pids:
        gfx1, vram1 = _snapshot(pid, pdev)
        gfx0, _ = first[pid]
        dn = max(0, gfx1 - gfx0)
        pct = dn / (dt * 1e9) * 100.0
        rows.append((names[pid], pct, vram1 / 1024.0, pid))

    rows.sort(key=lambda r: -r[1])
    busy = _gpu_busy(dev) if dev else None
    return rows, busy


def main():
    rows, busy = sample()
    for name, pct, vram_mib, pid in rows:
        print(f"{name}\t{pct:.1f}\t{vram_mib:.0f}\t{pid}")
    if busy is not None:
        print(f"GPU\t{busy}\t0\t0")


if __name__ == "__main__":
    main()

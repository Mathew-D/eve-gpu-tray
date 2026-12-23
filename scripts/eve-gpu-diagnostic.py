#!/usr/bin/env python3
"""
eve-gpu-diagnostic.py - One-shot per-client GPU utilization diagnostic for EVE Online.

Identifies which EVE Online client (exefile.exe) is responsible for abnormal
AMD GPU utilization by sampling DRM fdinfo engine counters.

Per-process engine utilization and VRAM/GTT accounting are read from
/proc/<pid>/fdinfo (drm-engine-* counters). On kernels with
yama.ptrace_scope=1 this requires the script to run with sufficient
privilege (e.g. ``sudo python3 eve-gpu-diagnostic.py``) because the EVE
processes are not descendants of the diagnostic process.

The script NEVER prints, logs, or stores EVE command lines or tokens.
It only extracts the account ``name`` claim from the SSO JWT in memory.
It never modifies, signals, or kills any process.
"""

import argparse
import base64
import contextlib
import glob
import io
import json
import os
import re
import subprocess
import sys
import time

# Account handle (SSO JWT "name" claim) -> character name
ACCOUNT_TO_CHARACTER = {
    "matt1014": "Nicorn Aylet",
    "miner3-101": "Lt Nicorn",
    "private_nicorn": "Private Nicorn",
    "nicorn-captain": "Captain Nicorn",
    "matt_miner": "Sir Nicorn",
}

ENGINE_DISPLAY_ORDER = ["GFX", "Compute", "DMA", "Decode", "Encode"]

ENGINE_MAP = {
    "gfx": "GFX",
    "compute": "Compute",
    "sdma": "DMA",
    "dec": "Decode",
    "enc": "Encode",
}

ABNORMAL_PEAK_THRESHOLD = 30.0   # percent, per engine, over any sample interval
ABNORMAL_AVG_THRESHOLD = 30.0    # percent, sustained average per engine


# ---------------------------------------------------------------------------
# Process discovery and identification
# ---------------------------------------------------------------------------

def find_eve_pids():
    """Return {pid: exe_path_or_None} for running exefile.exe processes."""
    pids = {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        pid = int(name)
        try:
            with open(f"/proc/{pid}/comm", "r", encoding="utf-8",
                      errors="replace") as f:
                comm = f.read().strip()
        except OSError:
            continue
        if comm != "exefile.exe":
            continue
        # Confirm via cmdline that this is an EVE binary (read in memory only;
        # the cmdline contains SSO tokens and must never be printed).
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                raw = f.read()
        except OSError:
            raw = b""
        if b"exefile.exe" not in raw:
            continue
        is_eve = (b"eveonline" in raw.lower() or b"CCP" in raw or
                  b"tranquility" in raw.lower())
        pids[pid] = is_eve
    return pids


def _jwt_account_name(cmdline: bytes):
    """Extract the account 'name' claim from the ssoToken JWT.

    Returns the account handle string, or None. The token itself is never
    returned, stored, or printed.
    """
    for arg in cmdline.split(b"\0"):
        if not arg.startswith(b"/ssoToken="):
            continue
        token = arg.split(b"=", 1)[1].strip()
        parts = token.split(b".")
        if len(parts) != 3:
            continue
        try:
            payload = parts[1]
            payload += b"=" * (-len(payload) % 4)
            claims = json.loads(base64.urlsafe_b64decode(payload))
        except Exception:
            return None
        name = claims.get("name")
        return name if isinstance(name, str) else None
    return None


def identify_clients(pids):
    """Map pid -> {'character': str, 'account': str|None, 'identified': bool}."""
    clients = {}
    for pid in pids:
        info = {"character": None, "account": None, "identified": False}
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                raw = f.read()
            account = _jwt_account_name(raw)
            info["account"] = account
            if account in ACCOUNT_TO_CHARACTER:
                info["character"] = ACCOUNT_TO_CHARACTER[account]
                info["identified"] = True
        except OSError:
            pass
        clients[pid] = info
    return clients


def find_gpu_processes():
    """Scan /proc for processes holding /dev/dri/* file descriptors.

    Returns {pid: comm}. This catches GPU consumers that are NOT EVE clients
    (plugins, helpers, crash handlers, other apps) — including ones that
    survive after EVE exits. Requires sufficient privilege to read other
    processes' fd links (same restriction as fdinfo).
    """
    out = {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        pid = int(name)
        fd_dir = f"/proc/{pid}/fd"
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        found = False
        for fd in fds:
            try:
                if "/dev/dri/" in os.readlink(os.path.join(fd_dir, fd)):
                    found = True
                    break
            except OSError:
                continue
        if not found:
            continue
        try:
            with open(f"/proc/{pid}/comm", "r", errors="replace") as f:
                comm = f.read().strip()
        except OSError:
            comm = "?"
        out[pid] = comm
    return out


# ---------------------------------------------------------------------------
# DRM fdinfo sampling
# ---------------------------------------------------------------------------

def _find_gpu_sysfs():
    """Locate the sysfs device dir for the amdgpu card (has gpu_busy_percent)."""
    candidates = []
    for busy in glob.glob("/sys/class/drm/card[0-9]*/device/gpu_busy_percent"):
        dev = os.path.dirname(busy)  # .../cardN/device
        try:
            with open(os.path.join(dev, "uevent"), "r",
                      errors="replace") as f:
                uevent = f.read()
        except OSError:
            continue
        if "DRIVER=amdgpu" in uevent:
            candidates.append(dev)
    candidates.sort()
    return candidates[0] if candidates else None


def _gpu_pdev(dev):
    """PCI BDF (e.g. 0000:28:00.0) of the selected GPU, or None."""
    if not dev:
        return None
    try:
        with open(os.path.join(dev, "uevent"), "r", errors="replace") as f:
            for line in f:
                if line.startswith("PCI_SLOT_NAME="):
                    return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return None


def _amdgpu_fd_candidates(pid):
    """Return fd numbers that point at /dev/dri/* for this process.

    Uses readlink on /proc/<pid>/fd/* when permitted. Returns (fds, error).
    """
    fd_dir = f"/proc/{pid}/fd"
    try:
        fds = os.listdir(fd_dir)
    except OSError as e:
        return [], str(e)
    out = []
    denied = 0
    for fd in fds:
        try:
            target = os.readlink(os.path.join(fd_dir, fd))
        except PermissionError:
            denied += 1
            continue
        except OSError:
            continue
        if "/dev/dri/" in target:
            out.append(int(fd))
    if not out and denied == len(fds) and fds:
        return [], "permission denied"
    return out, None


def _parse_fdinfo(text):
    """Parse an fdinfo blob -> {key: (value_str, unit_str|None)}.

    Line-based: ``key:\\tvalue [unit]``. Only drm-* keys are retained.
    """
    fields = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, _, rest = line.partition(":")
        key = key.strip()
        if not key.startswith("drm-"):
            continue
        rest = rest.strip().split()
        if not rest:
            continue
        val, unit = rest[0], (rest[1] if len(rest) > 1 else None)
        fields[key] = (val, unit)
    return fields


def _fdinfo_int(fields, key):
    """Integer value of an fdinfo field, memory units normalized to KiB."""
    if key not in fields:
        return None
    val, unit = fields[key]
    try:
        n = int(val)
    except ValueError:
        return None
    if unit == "MiB":
        n *= 1024
    elif unit == "GiB":
        n *= 1024 * 1024
    elif unit == "B":
        n //= 1024
    return n


def _snapshot_pid(pid, fd_cache, gpu_pdev):
    """One fdinfo snapshot for a process.

    Returns (data, error) where data = {
        'clients': {client_id: {'engines': {name: ns}, 'vram_kib': int,
                                 'gtt_kib': int}},
        'wall': float,
    }
    """
    cached = fd_cache.get(pid)
    if cached is None:
        fds, err = _amdgpu_fd_candidates(pid)
        fd_cache[pid] = (fds, err)
    else:
        fds, err = cached
    if err:
        return None, err

    wall = time.monotonic()
    clients = {}
    any_denied = False
    for fd in fds:
        try:
            with open(f"/proc/{pid}/fdinfo/{fd}", "r",
                      errors="replace") as f:
                text = f.read()
        except PermissionError:
            any_denied = True
            continue
        except OSError:
            continue
        fields = _parse_fdinfo(text)
        cid = _fdinfo_int(fields, "drm-client-id")
        if cid is None:
            continue
        # Only count fds belonging to the target GPU (drm-pdev is a string).
        if gpu_pdev:
            pdev = fields.get("drm-pdev", (None,))[0]
            if pdev is not None and pdev != gpu_pdev:
                continue
        if cid in clients:
            continue  # duplicate fd of same DRM client: counters identical
        engines = {}
        for k, (val, _unit) in fields.items():
            if k.startswith("drm-engine-"):
                try:
                    ns = int(val)
                except ValueError:
                    continue
                eng = ENGINE_MAP.get(k[len("drm-engine-"):],
                                     k[len("drm-engine-"):].title())
                engines[eng] = ns
        clients[cid] = {
            "engines": engines,
            "vram_kib": _fdinfo_int(fields, "drm-total-vram") or 0,
            "gtt_kib": _fdinfo_int(fields, "drm-total-gtt") or 0,
        }
    if not clients:
        # refresh fd candidate cache: process may have opened GPU fds late
        fd_cache.pop(pid, None)
        if any_denied:
            return None, "permission denied"
        return {"clients": {}, "wall": wall}, None
    return {"clients": clients, "wall": wall}, None


def _aggregate_clients(client_map):
    """Sum engine ns and memory across DRM client-ids of one process."""
    engines = {}
    vram = gtt = 0
    for c in client_map.values():
        for eng, ns in c["engines"].items():
            engines[eng] = engines.get(eng, 0) + ns
        vram += c["vram_kib"]
        gtt += c["gtt_kib"]
    return engines, vram, gtt


# ---------------------------------------------------------------------------
# Device-level metrics
# ---------------------------------------------------------------------------

def _read_sysfs_int(path):
    try:
        with open(path, "r") as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return None


def read_gpu_busy_percent(dev):
    if not dev:
        return None
    return _read_sysfs_int(os.path.join(dev, "gpu_busy_percent"))


def _parse_pp_dpm(path):
    """Return active clock in MHz from a pp_dpm_* file."""
    try:
        with open(path, "r", errors="replace") as f:
            for line in f:
                if line.lstrip().startswith("*") or (
                        ":" in line and "*" in line.split(":")[0]):
                    m = re.search(r":\s*(\d+)Mhz", line)
                    if m:
                        return int(m.group(1))
    except OSError:
        pass
    return None


def read_hwmon(dev):
    """Return dict of temp(C)/power(W)/fan(rpm) from hwmon."""
    out = {}
    if not dev:
        return out
    for hw in glob.glob(os.path.join(dev, "hwmon", "hwmon*")):
        for f in os.listdir(hw):
            p = os.path.join(hw, f)
            if f.startswith("temp") and f.endswith("_input"):
                v = _read_sysfs_int(p)
                if v is not None:
                    out.setdefault("temps_c", []).append(v / 1000.0)
            elif f in ("power1_average", "power1_input"):
                v = _read_sysfs_int(p)
                if v is not None:
                    out["power_w"] = v / 1_000_000.0
            elif f == "fan1_input":
                v = _read_sysfs_int(p)
                if v is not None:
                    out["fan_rpm"] = v
    return out


def read_vram_totals(dev):
    if not dev:
        return None, None
    total = _read_sysfs_int(os.path.join(dev, "mem_info_vram_total"))
    used = _read_sysfs_int(os.path.join(dev, "mem_info_vram_used"))
    if total:
        total //= (1024 * 1024)
    if used:
        used //= (1024 * 1024)
    return total, used


def amdgpu_top_snapshot(timeout=15):
    """Run `amdgpu_top -J -s 500 -n 1` and return parsed dict or None."""
    exe = None
    for cand in ("amdgpu_top", "/run/current-system/sw/bin/amdgpu_top"):
        if cand == "amdgpu_top" or os.path.exists(cand):
            try:
                subprocess.run([cand, "--version"], capture_output=True,
                               timeout=5)
                exe = cand
                break
            except (OSError, subprocess.TimeoutExpired):
                continue
    if exe is None:
        return None
    try:
        proc = subprocess.run(
            [exe, "-J", "-s", "500", "-n", "1"],
            capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            return json.loads(line)
        except json.JSONDecodeError:
            continue
    return None


def summarize_device(dev, atop):
    """Build a device summary dict from amdgpu_top JSON and/or sysfs."""
    s = {"name": None, "busy": None, "sclk": None, "mclk": None,
         "temp_edge": None, "temp_junction": None, "power_w": None,
         "fan_rpm": None, "vram_total_mib": None, "vram_used_mib": None,
         "gpu_activity": None}
    if atop:
        try:
            d0 = atop["devices"][0]
            info = d0.get("Info", {})
            s["name"] = info.get("DeviceName") or info.get("ASIC Name")
            dp = info.get("DevicePath", {})
            s["pci"] = dp.get("pci")
            act = d0.get("gpu_activity", {})
            s["gpu_activity"] = {k: v.get("value") for k, v in act.items()
                                 if isinstance(v, dict)}
            vr = d0.get("VRAM", {})
            s["vram_total_mib"] = (vr.get("Total VRAM", {}) or {}).get("value")
            s["vram_used_mib"] = (vr.get("Total VRAM Usage", {}) or {}).get("value")
            sensors = d0.get("Sensors", {})
            def sval(k):
                v = sensors.get(k)
                return v.get("value") if isinstance(v, dict) else None
            s["sclk"] = sval("GFX_SCLK")
            s["mclk"] = sval("GFX_MCLK")
            s["temp_edge"] = sval("Edge Temperature")
            s["temp_junction"] = sval("Junction Temperature")
            s["power_w"] = sval("Average Power") or sval("GFX Power")
            s["fan_rpm"] = sval("Fan")
        except (KeyError, IndexError, TypeError):
            pass
    # sysfs fallbacks / overrides for values amdgpu_top may lack
    busy = read_gpu_busy_percent(dev)
    if busy is not None:
        s["busy"] = busy
    hw = read_hwmon(dev)
    if s["power_w"] is None:
        s["power_w"] = hw.get("power_w")
    if s["fan_rpm"] is None:
        s["fan_rpm"] = hw.get("fan_rpm")
    if s["temp_edge"] is None and hw.get("temps_c"):
        s["temp_edge"] = hw["temps_c"][0]
    if s["sclk"] is None and dev:
        s["sclk"] = _parse_pp_dpm(os.path.join(dev, "pp_dpm_sclk"))
    if s["mclk"] is None and dev:
        s["mclk"] = _parse_pp_dpm(os.path.join(dev, "pp_dpm_mclk"))
    vt, vu = read_vram_totals(dev)
    if s["vram_total_mib"] is None:
        s["vram_total_mib"] = vt
    if s["vram_used_mib"] is None:
        s["vram_used_mib"] = vu
    return s


# ---------------------------------------------------------------------------
# Sampling engine
# ---------------------------------------------------------------------------

REDISCOVER_EVERY = 5.0  # seconds between full /proc GPU-process rescans


def sample_clients(pids, seconds, interval, gpu_pdev=None):
    """Sample fdinfo for all pids. Returns (history, errors, busy_series,
    extra_procs).

    history: pid -> [(wall, {engine: ns}, vram_kib, gtt_kib)]
    extra_procs: pid -> comm for GPU processes discovered during sampling
    that were not in the initial pid set (e.g. plugins started mid-run).
    """
    history = {pid: [] for pid in pids}
    errors = {}
    busy_series = []
    extra_procs = {}
    fd_cache = {}
    deadline = time.monotonic() + seconds
    last_discover = 0.0
    first = True
    dev = _find_gpu_sysfs()
    while True:
        now = time.monotonic()
        if not first and now >= deadline:
            break
        first = False
        b = read_gpu_busy_percent(dev)
        if b is not None:
            busy_series.append(b)
        # Periodically rescan for new GPU processes (plugins, helpers).
        if now - last_discover >= REDISCOVER_EVERY:
            last_discover = now
            try:
                for pid, comm in find_gpu_processes().items():
                    if pid not in history:
                        history[pid] = []
                        extra_procs[pid] = comm
            except OSError:
                pass
        for pid in list(history):
            snap, err = _snapshot_pid(pid, fd_cache, gpu_pdev)
            if err:
                errors[pid] = err
                continue
            errors.pop(pid, None)
            eng, vram, gtt = _aggregate_clients(snap["clients"])
            history[pid].append((snap["wall"], eng, vram, gtt))
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(interval, remaining))
    return history, errors, busy_series, extra_procs


def compute_stats(history):
    """Per-pid per-engine avg/peak %, VRAM/GTT (last), trend."""
    stats = {}
    for pid, samples in history.items():
        if len(samples) < 2:
            stats[pid] = {"engines": {}, "vram_mib": None, "gtt_mib": None,
                          "usable": False}
            continue
        # union of engine names
        eng_names = set()
        for _, eng, _, _ in samples:
            eng_names.update(eng.keys())
        eng_stats = {}
        for name in eng_names:
            vals = []
            prev = None
            for wall, eng, _, _ in samples:
                cur = eng.get(name, 0)
                if prev is not None:
                    dt = wall - prev[0]
                    dn = cur - prev[1]
                    if dt > 0:
                        if dn < 0:
                            dn = 0  # counter reset / client churn
                        vals.append(dn / (dt * 1e9) * 100.0)
                prev = (wall, cur)
            if vals:
                eng_stats[name] = {
                    "avg": sum(vals) / len(vals),
                    "peak": max(vals),
                    "series": vals,
                }
        last = samples[-1]
        stats[pid] = {
            "engines": eng_stats,
            "vram_mib": last[2] / 1024.0,
            "gtt_mib": last[3] / 1024.0,
            "usable": True,
        }
    return stats


def score_client(eng_stats):
    """Dominant-engine score: worst (peak, avg) pair across engines."""
    best = (0.0, 0.0, None)  # peak, avg, engine
    for name, st in eng_stats.items():
        if st["peak"] > best[0] or (
                st["peak"] == best[0] and st["avg"] > best[1]):
            best = (st["peak"], st["avg"], name)
    return best


def is_abnormal(eng_stats):
    reasons = []
    for name, st in eng_stats.items():
        if st["peak"] >= ABNORMAL_PEAK_THRESHOLD:
            reasons.append(f"{name} peak {st['peak']:.0f}%")
        if st["avg"] >= ABNORMAL_AVG_THRESHOLD:
            reasons.append(f"{name} avg {st['avg']:.0f}%")
    # rising trend: second half avg > 1.5x first half on dominant engine
    peak, avg, eng = score_client(eng_stats)
    if eng and eng in eng_stats:
        series = eng_stats[eng]["series"]
        if len(series) >= 4:
            h = len(series) // 2
            a, b = sum(series[:h]) / h, sum(series[h:]) / (len(series) - h)
            if a > 1.0 and b > a * 1.5:
                reasons.append(f"{eng} rising ({a:.0f}% -> {b:.0f}%)")
    return reasons


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def _fmt_pct(v):
    return f"{v:.0f}%" if v is not None else "-"


def _fmt_mib(v):
    return f"{v:.0f} MiB" if v is not None else "-"


def _engine_columns(stats):
    """Engine names worth showing as table columns, in display order."""
    used = []
    for st in stats.values():
        for name, es in st["engines"].items():
            if es["peak"] >= 1.0 and name not in used:
                used.append(name)
    used.sort(key=lambda n: (
        ENGINE_DISPLAY_ORDER.index(n) if n in ENGINE_DISPLAY_ORDER
        else len(ENGINE_DISPLAY_ORDER), n))
    return used


def _print_table(entries, stats, errors, used_engines, label_width=20):
    """Print one process table. entries = [(pid, label)].

    Returns list of row dicts: {pid, label, score, reasons}.
    """
    header = f"{'Process':<{label_width}} {'PID':>7}"
    for e in used_engines:
        header += f" {e + ' a/p':>11}"
    header += f" {'VRAM':>9} {'GTT':>9}  Flags"
    print(header)
    print("-" * len(header))

    rows = []
    for pid, label in entries:
        st = stats.get(pid, {})
        if not st.get("usable"):
            flag = errors.get(pid, "no data")
            dashes = " ".join(f"{'-':>11}" for _ in used_engines)
            print(f"{label:<{label_width}} {pid:>7} {dashes}"
                  f" {'-':>9} {'-':>9}  {flag}")
            continue
        cells = []
        for e in used_engines:
            es = st["engines"].get(e)
            cells.append(f"{es['avg']:.0f}/{es['peak']:.0f}%" if es
                         else "-")
        reasons = is_abnormal(st["engines"])
        flag = "LIKELY ABNORMAL" if reasons else ""
        print(f"{label:<{label_width}} {pid:>7} " +
              " ".join(f"{c:>11}" for c in cells) +
              f" {_fmt_mib(st['vram_mib']):>9} {_fmt_mib(st['gtt_mib']):>9}  "
              f"{flag}")
        if reasons:
            print(f"{'':{label_width}} {'':>7}   -> {'; '.join(reasons)}")
        rows.append({"pid": pid, "label": label,
                     "score": score_client(st["engines"]),
                     "reasons": reasons})
    return rows


def print_report(device, clients, stats, errors, busy_series, seconds,
                 others=None):
    print("EVE GPU Diagnostic")
    print("=" * 60)
    if device.get("name"):
        print(f"GPU: {device['name']}")
    if device.get("busy") is not None:
        line = f"Overall GPU utilization: {device['busy']}%"
        if busy_series:
            line += (f" (avg {_fmt_pct(sum(busy_series)/len(busy_series))}, "
                     f"peak {_fmt_pct(max(busy_series))} over {seconds:.0f}s)")
        print(line)
    if device.get("vram_used_mib") is not None:
        vt = device.get("vram_total_mib")
        if vt:
            print(f"VRAM: {device['vram_used_mib'] / 1024:.1f} / "
                  f"{vt / 1024:.1f} GiB")
        else:
            print(f"VRAM used: {device['vram_used_mib']:.0f} MiB")
    temps = []
    if device.get("temp_edge") is not None:
        temps.append(f"edge {device['temp_edge']:.0f}C")
    if device.get("temp_junction") is not None:
        temps.append(f"junction {device['temp_junction']:.0f}C")
    if temps:
        print(f"Temperature: {', '.join(temps)}")
    if device.get("sclk") or device.get("mclk"):
        print(f"Clocks: GFX {device.get('sclk') or '-'} MHz, "
              f"MEM {device.get('mclk') or '-'} MHz")
    if device.get("power_w") is not None:
        print(f"Power: {device['power_w']:.0f} W")
    print(f"Sampling duration: {seconds:.0f} seconds")
    print()

    others = others or {}
    used_engines = _engine_columns(stats)

    rows = []
    unidentified = []
    if clients:
        print("EVE Online clients:")
        entries = []
        for pid, info in sorted(clients.items()):
            character = info["character"] or "UNIDENTIFIED"
            if not info["identified"]:
                unidentified.append((pid, info["account"]))
            entries.append((pid, character))
        rows = _print_table(entries, stats, errors, used_engines)
    else:
        print("(no EVE Online clients running)")

    abnormal = [r for r in rows if r["reasons"]]

    if others:
        print()
        print("Other GPU processes (non-EVE: plugins, helpers, other apps):")
        orows = _print_table(sorted(others.items()), stats, errors,
                             used_engines)
        abnormal += [r for r in orows if r["reasons"]]

    print()
    if abnormal:
        abnormal.sort(key=lambda r: (r["score"][0], r["score"][1]),
                      reverse=True)
        print("Likely abnormal GPU consumers "
              "(sorted by peak engine utilization):")
        for r in abnormal:
            peak, avg, eng = r["score"]
            print(f"  - {r['label']} (pid {r['pid']}): {eng} peak "
                  f"{peak:.0f}%, avg {avg:.0f}%")
    elif rows or others:
        print("No process exceeded abnormal-usage thresholds "
              f"(peak >= {ABNORMAL_PEAK_THRESHOLD:.0f}% or "
              f"avg >= {ABNORMAL_AVG_THRESHOLD:.0f}% per engine).")

    if unidentified:
        print()
        print("WARNING: could not identify the following client(s):")
        for pid, acct in unidentified:
            extra = f" (account: {acct})" if acct else ""
            print(f"  - pid {pid}{extra} — no SSO token 'name' claim matched "
                  f"the known account table")

    denied = [pid for pid, e in errors.items() if "denied" in e]
    if denied:
        print()
        print("WARNING: per-process GPU engine metrics were NOT available "
              "for one or more processes (permission denied reading "
              "/proc/<pid>/fdinfo).")
        print("This is caused by kernel.yama.ptrace_scope=1: only a "
              "process's descendants may read its fdinfo.")
        print("Re-run with elevated privileges for full per-client data:")
        print("    sudo python3 eve-gpu-diagnostic.py")

    if not any(st.get("usable") for st in stats.values()):
        print()
        print("NOTE: no per-process samples were collected; only device-level "
              "totals above are meaningful.")


def run_once(seconds, interval, save_path=None):
    """One sampling pass. Returns 0 on success, 1 if nothing found."""
    dev = _find_gpu_sysfs()
    atop = amdgpu_top_snapshot()

    # EVE clients are found via comm/cmdline (readable without privilege).
    # Other GPU consumers are found via /dev/dri fd scan (needs privilege
    # for non-descendant processes, same as fdinfo).
    eve_pids = find_eve_pids()
    clients = identify_clients(eve_pids)
    gpu_procs = find_gpu_processes()
    others = {pid: comm for pid, comm in gpu_procs.items()
              if pid not in clients}

    all_pids = set(eve_pids) | set(others)
    if not all_pids:
        print("No EVE Online clients or GPU-using processes found.")
        return 1

    n_eve = len(eve_pids)
    n_other = len(others)
    print(f"Sampling GPU fdinfo for {n_eve} EVE client(s) and "
          f"{n_other} other GPU process(es) for {seconds:.0f}s "
          f"(interval {interval:.1f}s)...", file=sys.stderr)

    pdev = _gpu_pdev(dev)
    history, errors, busy_series, extra_procs = sample_clients(
        all_pids, seconds, interval, pdev)

    # Merge processes discovered mid-run (e.g. a plugin that just started).
    for pid, comm in extra_procs.items():
        if comm == "exefile.exe":
            info = identify_clients({pid})[pid]
            clients[pid] = info
        else:
            others[pid] = comm

    stats = compute_stats(history)
    device = summarize_device(dev, atop)

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        print_report(device, clients, stats, errors, busy_series, seconds,
                     others=others)
    report = buf.getvalue()
    sys.stdout.write(report)

    if save_path:
        with open(save_path, "a", encoding="utf-8") as f:
            f.write(f"\n===== capture {time.strftime('%Y-%m-%d %H:%M:%S')} =====\n")
            f.write(report)
    return 0


def main():
    ap = argparse.ArgumentParser(
        description="One-shot per-client GPU utilization diagnostic for EVE Online")
    ap.add_argument("--seconds", "-s", type=float, default=10.0,
                    help="sampling duration in seconds (default: 10)")
    ap.add_argument("--interval", "-i", type=float, default=1.0,
                    help="fdinfo sample interval in seconds (default: 1.0)")
    ap.add_argument("--save", type=str, default=None, metavar="FILE",
                    help="append each capture (timestamped) to FILE")
    ap.add_argument("--loop", type=float, default=0.0, metavar="SECONDS",
                    help="repeat captures every SECONDS seconds until Ctrl-C "
                         "(implies continuous logging; combine with --save)")
    args = ap.parse_args()

    seconds = max(2.0, args.seconds)
    interval = max(0.2, min(args.interval, seconds / 2))

    if args.loop > 0:
        # continuous mode: one capture every --loop seconds
        save_path = args.save or os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            "eve-gpu-captures.log")
        print(f"Logging captures to {save_path} every {args.loop:.0f}s "
              "— Ctrl-C to stop.", file=sys.stderr)
        while True:
            try:
                run_once(seconds, interval, save_path)
            except KeyboardInterrupt:
                raise
            except Exception as e:
                print(f"capture failed: {e}", file=sys.stderr)
            time.sleep(args.loop)
    else:
        sys.exit(run_once(seconds, interval, args.save))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)

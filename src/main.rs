//! eve-gpu-tray — lightweight StatusNotifierItem tray app for EVE Online
//! per-client GPU utilization.
//!
//! Everything is done in-process: /proc scanning, JWT account-name decode,
//! sysfs GPU stats. Per-client engine counters need root (yama ptrace_scope),
//! so when authenticated the tray re-executes *itself* as
//! `sudo -n eve-gpu-tray --sample <pids> --pdev <bdf>` which reads
//! /proc/<pid>/fdinfo and prints TSV. No Python involved in the poll path.

use ksni::blocking::TrayMethods;
use ksni::menu::{Disposition, MenuItem, StandardItem};
use ksni::{Icon, Status, ToolTip, Tray};
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const POLL_SECS: u64 = 4;
const SAMPLE_INTERVAL: Duration = Duration::from_millis(1250);
const DEFAULT_HOT_THRESHOLD: f64 = 30.0;
const DEFAULT_NOTIFY_TIMEOUT: f64 = 10.0; // seconds
const HOT_STREAK_NEEDED: u32 = 2;
const REAUTH_COOLDOWN: Duration = Duration::from_secs(60);

// ---------------------------------------------------------------------------
// small utilities
// ---------------------------------------------------------------------------

fn find_tool(candidates: &[&str]) -> Option<PathBuf> {
    if let Ok(path) = env::var("PATH") {
        for dir in path.split(':') {
            for c in candidates {
                let p = Path::new(dir).join(c);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    for c in candidates {
        for d in [
            "/run/current-system/sw/bin",
            "/run/wrappers/bin",
            "/usr/bin",
            "/usr/local/bin",
        ] {
            let p = Path::new(d).join(c);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn python() -> PathBuf {
    find_tool(&["python3", "python3.14", "python3.13"])
        .unwrap_or_else(|| PathBuf::from("/run/current-system/sw/bin/python3"))
}

fn sudo_bin() -> Option<PathBuf> {
    find_tool(&["sudo"])
}

fn scripts_dir() -> PathBuf {
    // Only used for the optional full-diagnostic capture (Python script).
    if let Ok(d) = env::var("EVE_GPU_HOME") {
        return PathBuf::from(d);
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            for cand in [
                dir.join("../share/eve-gpu-tray"),
                dir.join("../../share/eve-gpu-tray"),
            ] {
                if cand.join("eve-gpu-diagnostic.py").exists() {
                    return cand;
                }
            }
            if dir.join("eve-gpu-diagnostic.py").exists() {
                return dir.to_path_buf();
            }
            // dev checkout: look for <repo>/scripts/eve-gpu-diagnostic.py
            for anc in dir.ancestors() {
                let cand = anc.join("scripts");
                if cand.join("eve-gpu-diagnostic.py").exists() {
                    return cand;
                }
            }
        }
    }
    PathBuf::from("/home/mdusome/eve-gpu-tray/scripts")
}

fn runtime_dir() -> PathBuf {
    env::var("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp"))
}

fn debug_log(msg: &str) {
    let path = runtime_dir().join("eve-gpu-tray.log");
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
        use std::io::Write;
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = writeln!(f, "{} {}", secs, msg);
    }
}

fn notify(title: &str, body: &str) {
    notify_opts(title, body, false);
}

fn notify_urgent(title: &str, body: &str) {
    notify_opts(title, body, true);
}

fn notify_opts(title: &str, body: &str, urgent: bool) {
    if let Some(ns) = find_tool(&["notify-send"]) {
        let mut c = Command::new(ns);
        c.arg(title)
            .arg(body)
            .arg("-t")
            .arg(((notify_timeout_secs() * 1000.0) as u64).to_string());
        if urgent {
            c.args(["-u", "critical"]);
        }
        match c.output() {
            Ok(o) => debug_log(&format!(
                "notify-send exit={:?} stderr={}",
                o.status.code(),
                String::from_utf8_lossy(&o.stderr).trim()
            )),
            Err(e) => debug_log(&format!("notify-send spawn failed: {e}")),
        }
    } else {
        debug_log("notify-send not found in PATH or fallbacks");
    }
}

// ---------------------------------------------------------------------------
// /proc scanning: EVE pids + character names (no tokens ever stored)
// ---------------------------------------------------------------------------

fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let mut vals = Vec::with_capacity(s.len());
    for b in s.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            b'=' => break,
            _ => return None,
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    for chunk in vals.chunks(4) {
        let n = chunk.len();
        let mut acc: u32 = 0;
        for (i, &v) in chunk.iter().enumerate() {
            acc |= (v as u32) << (18 - 6 * i);
        }
        out.push((acc >> 16) as u8);
        if n > 2 {
            out.push((acc >> 8) as u8);
        }
        if n > 3 {
            out.push(acc as u8);
        }
    }
    Some(out)
}

/// Minimal `"name":"..."` extraction from a JSON object (JWT payload).
fn json_string_field(json: &[u8], key: &str) -> Option<String> {
    let s = std::str::from_utf8(json).ok()?;
    let needle = format!("\"{}\"", key);
    let pos = s.find(&needle)?;
    let rest = &s[pos + needle.len()..];
    let colon = rest.find(':')?;
    let rest = &rest[colon + 1..];
    let q1 = rest.find('"')?;
    let rest = &rest[q1 + 1..];
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        if c == '"' {
            break;
        }
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some(other) => out.push(other),
                None => break,
            }
        } else {
            out.push(c);
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Extract the account handle from the /ssoToken= JWT in an exefile.exe
/// cmdline. Reads cmdline bytes in memory only; never logs or stores tokens.
fn jwt_account_name(cmdline: &[u8]) -> Option<String> {
    for arg in cmdline.split(|&b| b == 0) {
        if !arg.starts_with(b"/ssoToken=") {
            continue;
        }
        let token = &arg[b"/ssoToken=".len()..];
        let token = token.split(|&b| b == b' ' || b == b'\t').next().unwrap_or(token);
        let text = std::str::from_utf8(token).ok()?;
        let mut parts = text.split('.');
        let (_h, payload, _s) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() {
            continue;
        }
        let decoded = b64url_decode(payload)?;
        return json_string_field(&decoded, "name");
    }
    None
}

/// Optional settings from ~/.config/eve-gpu-poll/config (`key=value`,
/// `#` comments). Env vars take precedence.
fn config_value(key: &str) -> Option<String> {
    let path = env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_default()
        .join(".config/eve-gpu-poll/config");
    let text = fs::read_to_string(path).ok()?;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            if k.trim() == key {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn hot_threshold() -> f64 {
    env::var("EVE_GPU_HOT_THRESHOLD")
        .ok()
        .and_then(|s| s.parse::<f64>().ok())
        .or_else(|| config_value("hot_threshold").and_then(|s| s.parse::<f64>().ok()))
        .unwrap_or(DEFAULT_HOT_THRESHOLD)
}

/// Set `key=value` in ~/.config/eve-gpu-poll/config, preserving other keys.
fn save_config(key: &str, v: f64) {
    let path = env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_default()
        .join(".config/eve-gpu-poll/config");
    let mut lines: Vec<String> = fs::read_to_string(&path)
        .map(|t| t.lines().map(String::from).collect())
        .unwrap_or_default();
    let prefix = format!("{}=", key);
    let newline = format!("{}={}", key, v);
    let mut replaced = false;
    for l in lines.iter_mut() {
        let t = l.trim_start();
        if !t.starts_with('#') && t.starts_with(&prefix) {
            *l = newline.clone();
            replaced = true;
        }
    }
    if !replaced {
        lines.push(newline);
    }
    if let Some(dir) = path.parent() {
        let _ = fs::create_dir_all(dir);
    }
    let _ = fs::write(&path, format!("{}\n", lines.join("\n")));
}

fn set_hot_threshold(v: f64) {
    save_config("hot_threshold", v);
}

fn notify_timeout_secs() -> f64 {
    env::var("EVE_GPU_NOTIFY_TIMEOUT")
        .ok()
        .and_then(|s| s.parse::<f64>().ok())
        .or_else(|| {
            config_value("notify_timeout").and_then(|s| s.parse::<f64>().ok())
        })
        .unwrap_or(DEFAULT_NOTIFY_TIMEOUT)
}

fn account_map() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let path = env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_default()
        .join(".config/eve-gpu-poll/account-map");
    if let Ok(text) = fs::read_to_string(path) {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((a, c)) = line.split_once('=') {
                map.insert(a.trim().to_string(), c.trim().to_string());
            }
        }
    }
    map
}

/// All exefile.exe EVE clients as (pid, display name).
fn find_eve_clients() -> Vec<(u32, String)> {
    let map = account_map();
    let mut out = Vec::new();
    let Ok(procs) = fs::read_dir("/proc") else { return out };
    for e in procs.flatten() {
        let fname = e.file_name();
        let Some(s) = fname.to_str() else { continue };
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = s.parse::<u32>() else { continue };
        let comm = fs::read_to_string(format!("/proc/{}/comm", pid))
            .unwrap_or_default();
        if comm.trim() != "exefile.exe" {
            continue;
        }
        let Ok(raw) = fs::read(format!("/proc/{}/cmdline", pid)) else {
            continue;
        };
        let lower: Vec<u8> = raw.iter().map(|b| b.to_ascii_lowercase()).collect();
        let is_eve = lower
            .windows(b"exefile.exe".len())
            .any(|w| w == b"exefile.exe")
            && (lower
                .windows(b"eveonline".len())
                .any(|w| w == b"eveonline")
                || lower
                    .windows(b"tranquility".len())
                    .any(|w| w == b"tranquility"));
        if !is_eve {
            continue;
        }
        let name = jwt_account_name(&raw)
            .map(|acct| map.get(&acct).cloned().unwrap_or(acct))
            .unwrap_or_else(|| format!("client-{}", pid));
        out.push((pid, name));
    }
    out.sort_by_key(|(pid, _)| *pid);
    out
}

// ---------------------------------------------------------------------------
// GPU device stats via sysfs (unprivileged)
// ---------------------------------------------------------------------------

fn gpu_dev() -> Option<PathBuf> {
    let drm = Path::new("/sys/class/drm");
    let mut devs: Vec<PathBuf> = Vec::new();
    for e in fs::read_dir(drm).ok()?.flatten() {
        let s = e.file_name();
        let Some(s) = s.to_str() else { continue };
        if !(s.starts_with("card") && s[4..].bytes().all(|b| b.is_ascii_digit())) {
            continue;
        }
        let dev = e.path().join("device");
        if fs::read_to_string(dev.join("uevent"))
            .unwrap_or_default()
            .contains("DRIVER=amdgpu")
        {
            devs.push(dev);
        }
    }
    devs.sort();
    devs.into_iter().next()
}

fn gpu_busy(dev: &Path) -> Option<f64> {
    fs::read_to_string(dev.join("gpu_busy_percent"))
        .ok()?
        .trim()
        .parse::<f64>()
        .ok()
}

fn gpu_pdev(dev: &Path) -> Option<String> {
    for line in fs::read_to_string(dev.join("uevent")).ok()?.lines() {
        if let Some(v) = line.strip_prefix("PCI_SLOT_NAME=") {
            return Some(v.trim().to_string());
        }
    }
    None
}

// ---------------------------------------------------------------------------
// privileged sampler (--sample mode, run under sudo)
// ---------------------------------------------------------------------------

fn parse_mem_kib(text: &str) -> u64 {
    let mut it = text.split_whitespace();
    let (Some(num), unit) = (it.next(), it.next().unwrap_or("KiB")) else {
        return 0;
    };
    let Ok(n) = num.parse::<u64>() else { return 0 };
    match unit {
        "MiB" => n * 1024,
        "GiB" => n * 1024 * 1024,
        "TiB" => n * 1024 * 1024 * 1024,
        "B" => n / 1024,
        _ => n, // KiB and anything else assumed KiB
    }
}

/// One fdinfo pass over a process's /dev/dri fds.
/// Returns (gfx_engine_ns, vram_kib), deduplicated by drm-client-id.
fn fdinfo_snapshot(pid: u32, pdev: Option<&str>) -> (u64, u64) {
    let fd_dir = format!("/proc/{}/fd", pid);
    let mut gfx_ns = 0u64;
    let mut vram_kib = 0u64;
    let mut seen: HashSet<String> = HashSet::new();

    let Ok(entries) = fs::read_dir(&fd_dir) else { return (0, 0) };
    for e in entries.flatten() {
        let Ok(target) = fs::read_link(e.path()) else { continue };
        if !target.to_string_lossy().contains("/dev/dri/") {
            continue;
        }
        let Ok(fdname) = e.file_name().into_string() else { continue };
        let Ok(text) = fs::read_to_string(format!("/proc/{}/fdinfo/{}", pid, fdname))
        else {
            continue;
        };

        let mut client_id: Option<String> = None;
        let mut pdev_ok = true;
        let mut engine_ns: Option<u64> = None;
        let mut mem_kib = 0u64;
        for line in text.lines() {
            let Some((k, v)) = line.split_once(':') else { continue };
            match k.trim() {
                "drm-client-id" => client_id = Some(v.trim().to_string()),
                "drm-pdev" => {
                    if let Some(want) = pdev {
                        if v.trim() != want {
                            pdev_ok = false;
                        }
                    }
                }
                "drm-engine-gfx" => {
                    engine_ns = v
                        .trim()
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok());
                }
                "drm-total-vram" => mem_kib = parse_mem_kib(v.trim()),
                _ => {}
            }
        }
        let Some(cid) = client_id else { continue };
        if !pdev_ok || !seen.insert(cid) {
            continue;
        }
        if let Some(n) = engine_ns {
            gfx_ns += n;
        }
        vram_kib += mem_kib;
    }
    (gfx_ns, vram_kib)
}

/// Two snapshots SAMPLE_INTERVAL apart; returns (pid, gfx_pct, vram_mib).
fn sample_rows(pids: &[u32], pdev: Option<&str>) -> Vec<(u32, f64, f64)> {
    if pids.is_empty() {
        return Vec::new();
    }
    let pd = pdev;
    let first: Vec<(u64, u64)> =
        pids.iter().map(|p| fdinfo_snapshot(*p, pd)).collect();
    thread::sleep(SAMPLE_INTERVAL);
    let dt = SAMPLE_INTERVAL.as_secs_f64();

    pids.iter()
        .enumerate()
        .map(|(i, pid)| {
            let (gfx1, vram_kib) = fdinfo_snapshot(*pid, pd);
            let (gfx0, _) = first[i];
            let dn = gfx1.saturating_sub(gfx0);
            let pct = dn as f64 / (dt * 1e9) * 100.0;
            (*pid, pct, vram_kib as f64 / 1024.0)
        })
        .collect()
}

/// `eve-gpu-tray --sample <pid>... [--pdev BDF]` — one-shot sampler.
fn sample_mode(args: &[String]) -> i32 {
    let (pids, pdev) = parse_sample_args(args);
    for (pid, pct, vram) in sample_rows(&pids, pdev.as_deref()) {
        println!("{}\t{:.1}\t{:.0}", pid, pct, vram);
    }
    0
}

/// `eve-gpu-tray --serve` — persistent privileged sampler.
///
/// Reads one request per stdin line: `<pdev-or-empty>\t<pid>,<pid>,...`
/// Responds with one `pid\tpct\tvram_mib` line per pid, then `DONE`.
/// Runs under pkexec/sudo; exits on stdin EOF.
fn serve_mode() -> i32 {
    use std::io::{BufRead, Write};
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let (pdev, pidstr) = match line.split_once('\t') {
            Some((a, b)) => (a, b),
            None => ("", line.as_str()),
        };
        let pids: Vec<u32> = pidstr
            .split(',')
            .filter_map(|s| s.trim().parse::<u32>().ok())
            .collect();
        let pd = if pdev.is_empty() { None } else { Some(pdev) };
        for (pid, pct, vram) in sample_rows(&pids, pd) {
            let _ = writeln!(out, "{}\t{:.1}\t{:.0}", pid, pct, vram);
        }
        let _ = writeln!(out, "DONE");
        let _ = out.flush();
    }
    0
}

fn parse_sample_args(args: &[String]) -> (Vec<u32>, Option<String>) {
    let mut pids: Vec<u32> = Vec::new();
    let mut pdev: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--pdev" {
            pdev = args.get(i + 1).cloned();
            i += 2;
        } else if let Ok(p) = args[i].parse::<u32>() {
            pids.push(p);
            i += 1;
        } else {
            i += 1;
        }
    }
    pids.retain(|p| *p > 0);
    (pids, pdev)
}

// ---------------------------------------------------------------------------
// persistent privileged sampler child (pkexec polkit auth, sudo fallback)
// ---------------------------------------------------------------------------

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin};
use std::sync::mpsc::{channel, Receiver};

const SAMPLE_TIMEOUT: Duration = Duration::from_secs(300);

struct Sampler {
    child: Child,
    stdin: ChildStdin,
    rx: Receiver<String>,
}

impl Sampler {
    fn spawn_with(mut cmd: Command) -> Option<Sampler> {
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let stdout = child.stdout.take()?;
        let stdin = child.stdin.take()?;
        let (tx, rx) = channel();
        thread::spawn(move || {
            let mut r = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                match r.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if tx.send(line.trim_end().to_string()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        Some(Sampler { child, stdin, rx })
    }

    /// Request one sample round; returns (pid, pct, vram_mib) rows.
    fn sample(&mut self, pids: &[u32], pdev: Option<&str>) -> Option<Vec<(u32, f64, f64)>> {
        let pidstr: Vec<String> = pids.iter().map(|p| p.to_string()).collect();
        let req = format!("{}\t{}\n", pdev.unwrap_or(""), pidstr.join(","));
        if self.stdin.write_all(req.as_bytes()).is_err() || self.stdin.flush().is_err() {
            return None;
        }
        let deadline = Instant::now() + SAMPLE_TIMEOUT;
        let mut rows = Vec::with_capacity(pids.len());
        loop {
            let remain = deadline.saturating_duration_since(Instant::now());
            if remain.is_zero() {
                self.kill_child();
                return None;
            }
            match self.rx.recv_timeout(remain) {
                Ok(line) if line == "DONE" => return Some(rows),
                Ok(line) => {
                    let mut it = line.split('\t');
                    if let (Some(p), Some(pc), Some(v)) =
                        (it.next(), it.next(), it.next())
                    {
                        if let (Ok(pid), Ok(pct), Ok(vram)) = (
                            p.parse::<u32>(),
                            pc.parse::<f64>(),
                            v.parse::<f64>(),
                        ) {
                            rows.push((pid, pct, vram));
                        }
                    }
                }
                Err(_) => {
                    self.kill_child();
                    return None;
                }
            }
        }
    }

    fn kill_child(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Sampler {
    fn drop(&mut self) {
        // stdin closes on drop -> --serve exits on EOF; kill as backstop.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Spawn the privileged sampler. Tries pkexec (native polkit agent prompt)
/// first, then `sudo -n` in case a timestamp is already valid.
fn spawn_sampler() -> Option<Sampler> {
    let exe = env::current_exe().ok()?;
    if let Some(pkexec) = find_tool(&["pkexec"]) {
        let mut c = Command::new(pkexec);
        c.arg(&exe).arg("--serve");
        debug_log("spawn_sampler: trying pkexec");
        if let Some(s) = Sampler::spawn_with(c) {
            return Some(s);
        }
    }
    if let Some(sudo) = sudo_bin() {
        let mut c = Command::new(sudo);
        c.arg("-n").arg(&exe).arg("--serve");
        debug_log("spawn_sampler: trying sudo -n");
        if let Some(s) = Sampler::spawn_with(c) {
            return Some(s);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// state
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Toon {
    pid: u32,
    name: String,
    pct: Option<f64>,
    #[allow(dead_code)]
    vram: Option<f64>,
}

#[derive(Default)]
struct State {
    rows: Vec<Toon>,
    busy: Option<f64>,
    hot: bool,
    heat: HashMap<u32, u32>,
    alerted: HashSet<u32>,
    authed: bool,
    poll_failing: bool,
    capture_pid: Option<u32>,
    hot_threshold: f64,
    notify_timeout: f64,
}

type Shared = Arc<Mutex<State>>;

// ---------------------------------------------------------------------------
// poll loop (unprivileged parent + privileged --sample child)
// ---------------------------------------------------------------------------

fn poll_loop(state: Shared, handle: ksni::blocking::Handle<EveTray>) {
    let mut sampler: Option<Sampler> = None;
    let mut last_spawn_attempt = Instant::now() - REAUTH_COOLDOWN;
    loop {
        // unprivileged data: client list, names, GPU busy, pdev
        let clients = find_eve_clients();
        let dev = gpu_dev();
        let busy = dev.as_ref().and_then(|d| gpu_busy(d));
        let pdev = dev.as_ref().and_then(|d| gpu_pdev(d));

        let mut degraded = false;
        let mut stats: HashMap<u32, (f64, f64)> = HashMap::new();
        if !clients.is_empty() {
            // (re)spawn the privileged sampler if needed, rate-limited
            if sampler.is_none()
                && last_spawn_attempt.elapsed() >= REAUTH_COOLDOWN
            {
                last_spawn_attempt = Instant::now();
                sampler = spawn_sampler();
            }
            if let Some(s) = sampler.as_mut() {
                let pids: Vec<u32> = clients.iter().map(|(p, _)| *p).collect();
                match s.sample(&pids, pdev.as_deref()) {
                    Some(rows_out) => {
                        let summary: Vec<String> = rows_out
                            .iter()
                            .map(|(p, pc, _)| format!("{}={:.0}%", p, pc))
                            .collect();
                        debug_log(&format!("sample ok: {}", summary.join(" ")));
                        for (pid, pct, vram) in rows_out {
                            stats.insert(pid, (pct, vram));
                        }
                    }
                    None => {
                        degraded = true;
                        sampler = None; // dead; respawn after cooldown
                        debug_log("sampler sample failed; will respawn");
                    }
                }
            } else {
                degraded = true;
            }
        }

        let mut rows: Vec<Toon> = clients
            .iter()
            .map(|(pid, name)| {
                let (pct, vram) = stats
                    .get(pid)
                    .map(|(p, v)| (Some(*p), Some(*v)))
                    .unwrap_or((None, None));
                Toon {
                    pid: *pid,
                    name: name.clone(),
                    pct,
                    vram,
                }
            })
            .collect();
        rows.sort_by(|a, b| b.pct.partial_cmp(&a.pct).unwrap_or(std::cmp::Ordering::Equal));

        // per-toon hot tracking: heat rises while >= threshold, decays on
        // dips (one sub-threshold sample doesn't reset). Alert once per toon
        // per hot episode; icon goes red while any toon is hot.
        {
            let mut st = state.lock().unwrap();
            st.authed = sampler.is_some();
            st.poll_failing = degraded;
            let threshold = hot_threshold();
            st.hot_threshold = threshold;
            st.notify_timeout = notify_timeout_secs();

            let mut heat = std::mem::take(&mut st.heat);
            let mut alerted = std::mem::take(&mut st.alerted);
            let current: HashSet<u32> = rows.iter().map(|r| r.pid).collect();
            heat.retain(|p, _| current.contains(p));
            alerted.retain(|p| current.contains(p));

            let mut any_hot = false;
            for r in &rows {
                let Some(p) = r.pct else { continue };
                if p >= threshold {
                    let e = heat.entry(r.pid).or_insert(0);
                    *e = (*e + 1).min(10);
                } else {
                    let e = heat.entry(r.pid).or_insert(0);
                    *e = e.saturating_sub(1);
                    if *e == 0 {
                        heat.remove(&r.pid);
                        alerted.remove(&r.pid);
                    }
                }
                if heat.get(&r.pid).copied().unwrap_or(0) >= HOT_STREAK_NEEDED {
                    any_hot = true;
                    if !alerted.contains(&r.pid) {
                        alerted.insert(r.pid);
                        debug_log(&format!("HOT alert: {} {:.0}%", r.name, p));
                        notify_urgent(
                            "EVE GPU",
                            &format!("{} at {:.0}% GFX", r.name, p),
                        );
                    }
                }
            }
            st.heat = heat;
            st.alerted = alerted;
            st.hot = any_hot;
            st.rows = rows;
            st.busy = busy;
        }
        // tell the SNI service to re-read icon/tooltip/label
        let _ = handle.update(|_| {});
        thread::sleep(Duration::from_secs(POLL_SECS));
    }
}

// ---------------------------------------------------------------------------
// icon pixmap: colored circle, ARGB32 network byte order
// ---------------------------------------------------------------------------

fn circle_icon(rgb: (u8, u8, u8)) -> Vec<Icon> {
    let (w, h) = (22i32, 22i32);
    let mut data = vec![0u8; (w * h * 4) as usize];
    let (cx, cy, r2) = (10.5f32, 10.5f32, 8.0f32 * 8.0);
    for y in 0..h {
        for x in 0..w {
            let dx = x as f32 - cx;
            let dy = y as f32 - cy;
            if dx * dx + dy * dy <= r2 {
                let i = ((y * w + x) * 4) as usize;
                data[i] = 255; // A
                data[i + 1] = rgb.0;
                data[i + 2] = rgb.1;
                data[i + 3] = rgb.2;
            }
        }
    }
    vec![Icon {
        width: w,
        height: h,
        data,
    }]
}

fn state_color(st: &State) -> (u8, u8, u8) {
    if st.hot {
        (0xd9, 0x53, 0x4f) // red — toon over threshold
    } else if st.poll_failing || !st.authed {
        (0xf0, 0xad, 0x4e) // orange — needs attention
    } else if st.rows.is_empty() {
        (0x4a, 0x90, 0xd9) // blue — idle
    } else {
        (0x5c, 0xb8, 0x5c) // green — all cool
    }
}

// ---------------------------------------------------------------------------
// tray
// ---------------------------------------------------------------------------

struct EveTray {
    state: Shared,
}

impl Tray for EveTray {
    fn id(&self) -> String {
        "eve-gpu-tray".into()
    }

    fn title(&self) -> String {
        "EVE GPU".into()
    }

    fn icon_name(&self) -> String {
        "utilities-system-monitor".into()
    }

    fn icon_pixmap(&self) -> Vec<Icon> {
        let st = self.state.lock().unwrap();
        circle_icon(state_color(&st))
    }

    fn tool_tip(&self) -> ToolTip {
        let st = self.state.lock().unwrap();
        let mut desc = String::new();
        if !st.authed {
            desc.push_str("unprivileged (per-toon % n/a)\n");
        }
        match st.busy {
            Some(b) => desc.push_str(&format!("GPU {:.0}%\n", b)),
            None => desc.push_str("GPU —\n"),
        }
        if st.rows.is_empty() {
            desc.push_str(if st.poll_failing {
                "poll failing"
            } else if st.authed {
                "no EVE clients"
            } else {
                "no data (unauthenticated)"
            });
        } else {
            for (i, r) in st.rows.iter().enumerate() {
                if i > 0 {
                    desc.push('\n');
                }
                let pct = r
                    .pct
                    .map(|p| format!("{:>5.0}%", p))
                    .unwrap_or_else(|| "    —".to_string());
                desc.push_str(&format!("{}  {}", pct, r.name));
            }
        }
        ToolTip {
            title: "EVE GPU".into(),
            description: desc,
            ..Default::default()
        }
    }

    fn x_ayatana_label(&self) -> String {
        let st = self.state.lock().unwrap();
        match st.busy {
            Some(b) if st.hot => format!("GPU {:.0}% !", b),
            Some(b) => format!("GPU {:.0}%", b),
            None => String::new(),
        }
    }

    fn status(&self) -> Status {
        let st = self.state.lock().unwrap();
        if st.hot {
            Status::NeedsAttention
        } else {
            Status::Active
        }
    }

    fn attention_icon_pixmap(&self) -> Vec<Icon> {
        circle_icon((0xd9, 0x53, 0x4f)) // red — shown in attention state
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        run_capture(self.state.clone());
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let s1 = self.state.clone();
        let s2 = self.state.clone();
        let s3 = self.state.clone();
        let s4 = self.state.clone();
        let (hot_label, notify_label) = {
            let st = self.state.lock().unwrap();
            let t = if st.hot_threshold > 0.0 {
                st.hot_threshold
            } else {
                DEFAULT_HOT_THRESHOLD
            };
            let n = if st.notify_timeout > 0.0 {
                st.notify_timeout
            } else {
                DEFAULT_NOTIFY_TIMEOUT
            };
            (
                format!("Hot threshold: {}%", t as u32),
                format!("Notify timeout: {}s", n as u32),
            )
        };
        vec![
            MenuItem::Standard(StandardItem {
                label: format!("eve-gpu-tray v{}", env!("CARGO_PKG_VERSION")),
                enabled: false,
                visible: true,
                icon_name: String::new(),
                icon_data: Vec::new(),
                shortcut: Vec::new(),
                disposition: Disposition::Normal,
                activate: Box::new(|_| {}),
            }),
            MenuItem::Separator,
            MenuItem::Standard(StandardItem {
                label: "Run diagnostic (15s)".into(),
                enabled: true,
                visible: true,
                icon_name: String::new(),
                icon_data: Vec::new(),
                shortcut: Vec::new(),
                disposition: Disposition::Normal,
                activate: Box::new(move |_t| {
                    run_capture(s1.clone());
                }),
            }),
            MenuItem::Standard(StandardItem {
                label: hot_label,
                enabled: true,
                visible: true,
                icon_name: String::new(),
                icon_data: Vec::new(),
                shortcut: Vec::new(),
                disposition: Disposition::Normal,
                activate: Box::new(move |_t| {
                    let s = s3.clone();
                    thread::spawn(move || {
                        let cur = s
                            .lock()
                            .map(|st| {
                                if st.hot_threshold > 0.0 {
                                    st.hot_threshold
                                } else {
                                    DEFAULT_HOT_THRESHOLD
                                }
                            })
                            .unwrap_or(DEFAULT_HOT_THRESHOLD);
                        let Some(v) = prompt_number("Hot threshold (%)", cur) else {
                            return;
                        };
                        if !(1.0..=100.0).contains(&v) {
                            notify("EVE GPU", "Invalid hot threshold (1-100)");
                            return;
                        }
                        set_hot_threshold(v);
                        if let Ok(mut st) = s.lock() {
                            st.hot_threshold = v;
                        }
                    });
                }),
            }),
            MenuItem::Standard(StandardItem {
                label: notify_label,
                enabled: true,
                visible: true,
                icon_name: String::new(),
                icon_data: Vec::new(),
                shortcut: Vec::new(),
                disposition: Disposition::Normal,
                activate: Box::new(move |_t| {
                    let s = s4.clone();
                    thread::spawn(move || {
                        let cur = s
                            .lock()
                            .map(|st| {
                                if st.notify_timeout > 0.0 {
                                    st.notify_timeout
                                } else {
                                    DEFAULT_NOTIFY_TIMEOUT
                                }
                            })
                            .unwrap_or(DEFAULT_NOTIFY_TIMEOUT);
                        let Some(v) = prompt_number("Notification timeout (seconds)", cur)
                        else {
                            return;
                        };
                        if !(1.0..=300.0).contains(&v) {
                            notify("EVE GPU", "Invalid timeout (1-300 s)");
                            return;
                        }
                        save_config("notify_timeout", v);
                        if let Ok(mut st) = s.lock() {
                            st.notify_timeout = v;
                        }
                    });
                }),
            }),
            MenuItem::Separator,
            MenuItem::Standard(StandardItem {
                label: "Quit".into(),
                enabled: true,
                visible: true,
                icon_name: String::new(),
                icon_data: Vec::new(),
                shortcut: Vec::new(),
                disposition: Disposition::Normal,
                activate: Box::new(move |_t| {
                    if let Ok(st) = s2.lock() {
                        if let Some(pid) = st.capture_pid {
                            if let Some(kill) = find_tool(&["kill"]) {
                                let _ = Command::new(kill)
                                    .arg(pid.to_string())
                                    .status();
                            }
                        }
                    }
                    std::process::exit(0);
                }),
            }),
        ]
    }
}

/// zenity --entry prompt; returns the parsed number, or None on cancel.
fn prompt_number(prompt: &str, current: f64) -> Option<f64> {
    let Some(zen) = find_tool(&["zenity"]) else {
        notify(
            "EVE GPU",
            "zenity not found; edit ~/.config/eve-gpu-poll/config",
        );
        return None;
    };
    let out = Command::new(zen)
        .args([
            "--entry",
            "--title=EVE GPU",
            "--text",
            prompt,
            "--entry-text",
        ])
        .arg(format!("{}", current))
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<f64>()
        .ok()
}

// ---------------------------------------------------------------------------
// full diagnostic capture (menu / click) — still uses the Python script
// ---------------------------------------------------------------------------

fn run_capture(state: Shared) {
    thread::spawn(move || {
        let dir = scripts_dir();
        let py = python();
        let diag = dir.join("eve-gpu-diagnostic.py");
        let log = runtime_dir().join("eve-gpu-captures.log");
        if !diag.exists() {
            debug_log("diagnostic script not found");
            return;
        }
        // privilege attempts, most-preferred first: pkexec (native polkit
        // prompt), sudo -n (if a timestamp is valid), plain python.
        let mk = |prog: &Path, pre: &[&str]| {
            let mut c = Command::new(prog);
            c.args(pre)
                .arg(&py)
                .arg("-u")
                .arg(&diag)
                .args(["-s", "15", "--save"])
                .arg(&log)
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            c
        };
        let mut attempts: Vec<Command> = Vec::new();
        if let Some(pk) = find_tool(&["pkexec"]) {
            attempts.push(mk(&pk, &[]));
        }
        if let Some(su) = sudo_bin() {
            attempts.push(mk(&su, &["-n"]));
        }
        attempts.push(mk(&py, &[]));

        let mut out_opt = None;
        for mut c in attempts {
            let Ok(child) = c.spawn() else { continue };
            let pid = child.id();
            if let Ok(mut st) = state.lock() {
                st.capture_pid = Some(pid);
            }
            let res = child.wait_with_output();
            if let Ok(mut st) = state.lock() {
                st.capture_pid = None;
            }
            if let Ok(o) = res {
                if o.status.success() {
                    out_opt = Some(o);
                    break;
                }
            }
        }
        if let Some(o) = out_opt {
            let text = String::from_utf8_lossy(&o.stdout).into_owned();
            let report = runtime_dir().join(format!("eve-gpu-last-report-{}.txt", std::process::id()));
            let _ = fs::write(&report, &text);
            if let Some(zen) = find_tool(&["zenity"]) {
                let _ = Command::new(zen)
                    .args(["--text-info", "--filename"])
                    .arg(&report)
                    .args([
                        "--title=EVE GPU Diagnostic",
                        "--width=720",
                        "--height=520",
                    ])
                    .status();
            }
        }
    });
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

fn main() {
    // ksni/zbus finds the session bus via $XDG_RUNTIME_DIR even without this
    // var, but libnotify (notify-send) requires it explicitly.
    if env::var("DBUS_SESSION_BUS_ADDRESS").is_err() {
        if let Ok(rt) = env::var("XDG_RUNTIME_DIR") {
            env::set_var(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("unix:path={}/bus", rt),
            );
        }
    }

    // privileged sampler mode: `eve-gpu-tray --sample <pid>... [--pdev BDF]`
    let args: Vec<String> = env::args().collect();
    if args.iter().any(|a| a == "--serve") {
        std::process::exit(serve_mode());
    }
    if let Some(pos) = args.iter().position(|a| a == "--sample") {
        std::process::exit(sample_mode(&args[pos + 1..]));
    }
    if args.iter().any(|a| a == "--selftest") {
        for tool in ["notify-send", "zenity", "pkexec", "sudo", "python3"] {
            println!(
                "{} -> {:?}",
                tool,
                find_tool(&[tool]).map(|p| p.display().to_string())
            );
        }
        println!("PATH={:?}", env::var("PATH"));
        println!(
            "/usr/bin/notify-send is_file={}",
            Path::new("/usr/bin/notify-send").is_file()
        );
        return;
    }
    if args.iter().any(|a| a == "--clients") {
        for (pid, name) in find_eve_clients() {
            println!("{}\t{}", pid, name);
        }
        return;
    }

    let state: Shared = Arc::new(Mutex::new(State::default()));

    let tray = EveTray { state: state.clone() };
    let handle = match tray.spawn() {
        Ok(h) => h,
        Err(e) => {
            eprintln!("eve-gpu-tray: failed to register tray: {e}");
            std::process::exit(1);
        }
    };

    {
        let st = state.clone();
        let h = handle.clone();
        thread::spawn(move || poll_loop(st, h));
    }

    loop {
        thread::sleep(Duration::from_secs(3600));
        if handle.is_closed() {
            break;
        }
    }
}

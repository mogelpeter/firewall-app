//! Everything that keeps working while the window is closed to the tray: ask mode, the rules,
//! the connection log, the statistics and the popup process. The UI only looks and asks.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, Command, Stdio};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::popup::{Choice, Reply, Request, ARG};
use crate::rules::{self, Rule};
use crate::traffic::{self, Bytes, History};
use crate::{fw, net, wfp};

const LOG_LIMIT: usize = 1000;
/// The same blocked or new connection is logged once in this many seconds.
const LOG_REPEAT: u64 = 60;
/// Defender's services, matched by service alone: its program path changes with every update.
const DEFENDER: [&str; 2] = ["WinDefend", "WdNisSvc"];
/// Services that must stay online while unknown programs are blocked.
const SERVICES: [&str; 9] = ["Dnscache", "Dhcp", "NlaSvc", "W32Time", "CryptSvc", "wuauserv", "BITS", "DoSvc", "UsoSvc"];
const ESSENTIAL: &str = "FWM_Essential_";

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct Config {
    ask: bool,
    /// firewall defaults from before ask mode, present while they are changed
    saved: Option<[fw::Profile; 3]>,
    rules: Vec<Rule>,
    next_id: u64,
}

#[derive(Clone)]
pub struct LogEntry {
    /// local "HH:MM:SS"
    pub time: String,
    pub app: String,
    pub inbound: bool,
    pub protocol: &'static str,
    pub remote: String,
    pub blocked: bool,
}

#[derive(Default)]
struct Popup {
    stdin: Option<ChildStdin>,
    /// which child is current, so a late exit of an old one changes nothing
    generation: u64,
    next_id: u64,
    /// asked and not answered yet
    pending: HashMap<u64, ((String, bool), Request)>,
    /// "Later": not asked again until restart
    ignored: HashSet<(String, bool)>,
}

#[derive(Default)]
struct Live {
    conns: Vec<(net::Conn, String)>,
    log: VecDeque<LogEntry>,
    seen: HashMap<(String, bool, String), u64>,
    /// bytes per program in the last poll interval, per second
    rates: HashMap<String, Bytes>,
    history: History,
}

#[derive(Default)]
pub struct Engine {
    config: Mutex<Config>,
    popup: Mutex<Popup>,
    live: Mutex<Live>,
    /// problems to show in Settings
    problems: Mutex<Vec<String>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn data_file(name: &str) -> Option<PathBuf> {
    Some(fw::secure_dir()?.join(name))
}

fn load<T: serde::de::DeserializeOwned + Default>(name: &str) -> T {
    data_file(name)
        .and_then(|f| std::fs::read(f).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save<T: Serialize>(name: &str, value: &T) -> Result<(), String> {
    let file = data_file(name).ok_or("data folder not available")?;
    let tmp = file.with_extension("tmp");
    let bytes = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, bytes).and_then(|()| std::fs::rename(&tmp, &file)).map_err(|e| format!("Not saved: {e}"))
}

fn spec(r: &Rule) -> fw::Spec {
    fw::Spec {
        name: r.fw_name(),
        app: r.app.clone(),
        service: String::new(),
        inbound: r.inbound,
        allow: r.allow,
        protocol: r.protocol,
        remote: r.remote.clone(),
        ports: r.ports.clone(),
    }
}

/// Outgoing allow rules for name resolution, address configuration, time, Windows Update and us.
fn essential_specs() -> Vec<fw::Spec> {
    let allow = |name: &str, app: String, service: &str| fw::Spec {
        name: format!("{ESSENTIAL}{name}"),
        app,
        service: service.into(),
        inbound: false,
        allow: true,
        protocol: rules::Proto::Any,
        remote: String::new(),
        ports: String::new(),
    };
    let svchost = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()) + r"\System32\svchost.exe";
    let mut v: Vec<_> = SERVICES.iter().map(|s| allow(s, svchost.clone(), s)).collect();
    v.extend(DEFENDER.iter().map(|s| allow(s, String::new(), s)));
    v.push(allow("System", "System".into(), ""));
    if let Ok(exe) = std::env::current_exe() {
        v.push(allow("App", exe.to_string_lossy().into_owned(), ""));
    }
    v
}

impl Engine {
    pub fn new() -> Arc<Self> {
        let engine = Engine { config: Mutex::new(load("engine.json")), ..Default::default() };
        lock(&engine.live).history = load("traffic.json");
        Arc::new(engine)
    }

    pub fn problems(&self) -> Vec<String> {
        lock(&self.problems).clone()
    }

    fn report(&self, r: Result<(), String>) {
        if let Err(e) = r {
            let mut p = lock(&self.problems);
            if !p.contains(&e) {
                p.push(e);
            }
        }
    }

    pub fn start(self: &Arc<Self>) {
        let (tx, rx) = channel();
        self.report(wfp::subscribe(tx));
        let me = self.clone();
        std::thread::spawn(move || {
            let mut devices = net::device_map();
            for d in rx {
                if net::dos_path(&d.app, &devices).is_none() {
                    devices = net::device_map(); // a drive appeared since
                }
                if let Some(path) = net::dos_path(&d.app, &devices) {
                    me.on_drop(path, d);
                }
            }
        });

        let counter = traffic::start().map_err(|e| self.report(Err(e))).ok();
        let me = self.clone();
        std::thread::spawn(move || me.poll(counter));

        let me = self.clone();
        std::thread::spawn(move || {
            me.resume();
            loop {
                std::thread::sleep(Duration::from_secs(10));
                me.report(me.sync());
            }
        });
    }

    /// Before the app exits: nothing may stay blocked or time-limited without the app.
    pub fn shutdown(&self) {
        let cfg = &mut lock(&self.config);
        if let Some(saved) = cfg.saved {
            if fw::set_defaults(saved).is_ok() {
                cfg.saved = None;
                let _ = fw::sync_specs(ESSENTIAL, &[]);
                self.report(save("engine.json", &**cfg));
            }
        }
        let permanent: Vec<_> = cfg.rules.iter().filter(|r| !r.timed() && r.active(rules::now())).map(spec).collect();
        let _ = fw::sync_specs(rules::NAME_PREFIX, &permanent);
        traffic::stop();
        let _ = save("traffic.json", &lock(&self.live).history);
    }

    // ---- ask mode ---------------------------------------------------------------

    pub fn ask(&self) -> bool {
        lock(&self.config).ask
    }

    fn apply_ask(cfg: &mut Config) -> Result<(), String> {
        let current = fw::defaults()?;
        // remember the previous state once, never our own blocking state
        if cfg.saved.is_none() {
            cfg.saved = Some(current);
            save("engine.json", cfg)?;
        }
        fw::sync_specs(ESSENTIAL, &essential_specs())?;
        fw::set_defaults(current.map(|_| fw::Profile { block_outbound: true, quiet: true }))
    }

    fn restore(cfg: &mut Config) -> Result<(), String> {
        if let Some(saved) = cfg.saved {
            fw::set_defaults(saved)?;
            cfg.saved = None;
        }
        fw::sync_specs(ESSENTIAL, &[])
    }

    pub fn set_ask(&self, on: bool) -> Result<(), String> {
        let mut cfg = lock(&self.config);
        if on {
            if !fw::enabled_everywhere()? {
                return Err("Windows Firewall is switched off for at least one network type. Turn it on first.".into());
            }
            // without the app nobody would be asked, so it has to come back after a restart
            if !crate::autostart::is_enabled() {
                crate::autostart::set(true)?;
            }
            if let Err(e) = Self::apply_ask(&mut cfg) {
                let _ = Self::restore(&mut cfg);
                return Err(e);
            }
        } else {
            Self::restore(&mut cfg)?;
        }
        cfg.ask = on;
        if !on {
            *lock(&self.popup) = Popup::default(); // closes an open popup's input
        }
        save("engine.json", &*cfg)
    }

    /// For the tray menu: flips ask mode, keeping the error for the Settings page.
    pub fn toggle_ask(&self) {
        self.report(self.set_ask(!self.ask()));
    }

    /// Re-applies what the settings say after a start.
    fn resume(&self) {
        let mut cfg = lock(&self.config);
        let r = if cfg.ask { Self::apply_ask(&mut cfg) } else { Self::restore(&mut cfg) };
        let r2 = save("engine.json", &*cfg);
        drop(cfg);
        self.report(r.and(r2));
        self.report(self.sync());
    }

    fn on_drop(self: &Arc<Self>, path: String, d: wfp::Drop) {
        let protocol = match d.protocol {
            6 => "TCP",
            17 => "UDP",
            1 | 58 => "ICMP",
            _ => "IP",
        };
        let port = if d.inbound { d.local_port } else { d.remote_port };
        let remote = if d.inbound {
            format!("{} -> port {port}", d.remote)
        } else {
            net::endpoint((d.remote, d.remote_port))
        };
        self.log(&path, d.inbound, protocol, remote.clone(), true);

        // a rule (ours, a VPN's, ...) that blocks is a decision, not a question
        if !by_default(&d.filter, d.inbound) || !self.ask() {
            return;
        }
        // unsolicited broadcasts and ICMP would only be noise
        if !(d.protocol == 6 || d.protocol == 17) || d.remote.is_multicast() {
            return;
        }
        let key = (fw::path_key(&path), d.inbound);
        {
            let popup = lock(&self.popup);
            if popup.ignored.contains(&key) || popup.pending.values().any(|(k, _)| *k == key) {
                return;
            }
        }
        if std::env::current_exe().is_ok_and(|e| fw::path_key(&e.to_string_lossy()) == key.0) {
            return;
        }
        let states = self.states(&key.0);
        if states[usize::from(!d.inbound)] == Some(true) || fw::coverage().is_ok_and(|c| c.contains_key(&key)) {
            return;
        }
        let app = if path == "System" { path } else { net::real_case(&path) };
        self.ask_user(Request { id: 0, app, inbound: d.inbound, remote, protocol: protocol.into(), states }, key);
    }

    fn ask_user(self: &Arc<Self>, mut request: Request, key: (String, bool)) {
        let mut popup = lock(&self.popup);
        popup.next_id += 1;
        request.id = popup.next_id;
        let Ok(mut line) = serde_json::to_string(&request) else { return };
        line.push('\n');
        let written = popup.stdin.as_mut().is_some_and(|s| s.write_all(line.as_bytes()).is_ok());
        if !written {
            match self.spawn_popup(popup.generation + 1) {
                Ok(mut stdin) => {
                    popup.generation += 1;
                    popup.pending.clear();
                    let ok = stdin.write_all(line.as_bytes()).is_ok();
                    popup.stdin = Some(stdin);
                    if !ok {
                        return;
                    }
                }
                Err(e) => return self.report(Err(format!("Popup not available: {e}"))),
            }
        }
        popup.pending.insert(request.id, (key, request));
    }

    fn spawn_popup(self: &Arc<Self>, generation: u64) -> std::io::Result<ChildStdin> {
        let mut child = Command::new(std::env::current_exe()?)
            .arg(ARG)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            return Err(std::io::Error::other("no pipes"));
        };
        let me = self.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Ok(reply) = serde_json::from_str::<Reply>(&line) {
                    me.answer(reply);
                }
            }
            let _ = child.wait();
            // whatever was not answered is asked again at the next attempt
            let mut popup = lock(&me.popup);
            if popup.generation == generation {
                popup.pending.clear();
                popup.stdin = None;
            }
        });
        Ok(stdin)
    }

    fn answer(&self, reply: Reply) {
        // stays pending until applied, so the program is not asked about again meanwhile
        let Some((key, request)) = lock(&self.popup).pending.get(&reply.id).cloned() else { return };
        if reply.choice == Choice::Ignore {
            let mut popup = lock(&self.popup);
            popup.ignored.insert(key);
            popup.pending.remove(&reply.id);
            return;
        }
        let rule = Rule {
            app: request.app.clone(),
            inbound: reply.inbound,
            allow: reply.choice != Choice::Block,
            until: (reply.choice == Choice::AllowHour).then(|| rules::now().unix + 3600),
            ..Default::default()
        };
        self.report(self.decide(rule));
        // the other direction can be set from the same window, the question stays open then
        if reply.inbound == request.inbound {
            lock(&self.popup).pending.remove(&reply.id);
        }
    }

    /// A program-wide decision replaces the earlier one for the same direction.
    fn decide(&self, rule: Rule) -> Result<(), String> {
        let key = fw::path_key(&rule.app);
        lock(&self.config).rules.retain(|r| !(plain(r) && r.inbound == rule.inbound && fw::path_key(&r.app) == key));
        self.sync()?;
        self.add_rule(rule)
    }

    /// Current decision for a program: incoming, outgoing.
    fn states(&self, key: &str) -> [Option<bool>; 2] {
        let now = rules::now();
        let cfg = lock(&self.config);
        [true, false].map(|inbound| {
            cfg.rules
                .iter()
                .find(|r| plain(r) && r.active(now) && r.inbound == inbound && fw::path_key(&r.app) == key)
                .map(|r| r.allow)
        })
    }

    // ---- rules --------------------------------------------------------------------

    pub fn rules(&self) -> Vec<Rule> {
        lock(&self.config).rules.clone()
    }

    pub fn add_rule(&self, mut rule: Rule) -> Result<(), String> {
        rule.validate()?;
        {
            let mut cfg = lock(&self.config);
            cfg.next_id += 1;
            rule.id = cfg.next_id;
            // put it in the firewall first, so a rule Windows rejects is never saved
            if rule.active(rules::now()) {
                fw::add_spec(&spec(&rule))?;
            }
            cfg.rules.push(rule);
            save("engine.json", &*cfg)?;
        }
        Ok(())
    }

    pub fn remove_rule(&self, id: u64) -> Result<(), String> {
        lock(&self.config).rules.retain(|r| r.id != id);
        self.sync()?;
        save("engine.json", &*lock(&self.config))
    }

    pub fn toggle_rule(&self, id: u64) -> Result<(), String> {
        if let Some(r) = lock(&self.config).rules.iter_mut().find(|r| r.id == id) {
            r.disabled = !r.disabled;
        }
        self.sync()?;
        save("engine.json", &*lock(&self.config))
    }

    /// Brings the firewall in line with the rules: schedules start and end, timed rules expire.
    fn sync(&self) -> Result<(), String> {
        let mut cfg = lock(&self.config);
        let now = rules::now();
        let before = cfg.rules.len();
        cfg.rules.retain(|r| !r.expired(now));
        if cfg.rules.len() != before {
            save("engine.json", &*cfg)?;
        }
        let active: Vec<_> = cfg.rules.iter().filter(|r| r.active(now)).map(spec).collect();
        fw::sync_specs(rules::NAME_PREFIX, &active)
    }

    // ---- live data ------------------------------------------------------------------

    fn log(&self, app: &str, inbound: bool, protocol: &'static str, remote: String, blocked: bool) {
        let t = unsafe { windows::Win32::System::SystemInformation::GetLocalTime() };
        let unix = rules::now().unix;
        let mut live = lock(&self.live);
        let key = (fw::path_key(app), inbound, remote.clone());
        if live.seen.insert(key, unix).is_some_and(|last| unix < last + LOG_REPEAT) {
            return;
        }
        if live.seen.len() > 4 * LOG_LIMIT {
            live.seen.retain(|_, last| unix < *last + LOG_REPEAT);
        }
        let time = format!("{:02}:{:02}:{:02}", t.wHour, t.wMinute, t.wSecond);
        live.log.push_front(LogEntry { time, app: app.into(), inbound, protocol, remote, blocked });
        live.log.truncate(LOG_LIMIT);
    }

    /// Connection table and traffic counters, every two seconds.
    fn poll(&self, counter: Option<traffic::Counter>) {
        const EVERY: u64 = 2;
        let mut paths: HashMap<u32, String> = HashMap::new();
        let mut known: HashSet<net::Conn> = HashSet::new();
        let mut ticks = 0u64;
        loop {
            let conns = net::connections();
            let bytes: HashMap<u32, Bytes> = counter.as_ref().map(|c| std::mem::take(&mut *lock(c))).unwrap_or_default();
            let mut path_of = |pid: u32| {
                paths
                    .entry(pid)
                    .or_insert_with(|| match net::process_path(pid) {
                        p if p.is_empty() => format!("Process {pid}"),
                        p => p,
                    })
                    .clone()
            };
            let listed: Vec<(net::Conn, String)> = conns.iter().map(|c| (c.clone(), path_of(c.pid))).collect();
            let traffic: Vec<(String, Bytes)> = bytes.iter().map(|(&pid, &b)| (path_of(pid), b)).collect();

            // new established TCP connections; incoming when we listen on that port
            let listening: HashSet<u16> = conns.iter().filter(|c| c.tcp && c.listening).map(|c| c.local.1).collect();
            for (c, app) in &listed {
                if let (true, Some(remote)) = (c.established, c.remote) {
                    if !known.contains(c) && !remote.0.is_loopback() {
                        let inbound = listening.contains(&c.local.1);
                        let remote = if inbound { format!("{} -> port {}", remote.0, c.local.1) } else { net::endpoint(remote) };
                        self.log(app, inbound, "TCP", remote, false);
                    }
                }
            }
            known = conns.iter().cloned().collect();
            let alive: HashSet<u32> = conns.iter().map(|c| c.pid).chain(bytes.keys().copied()).collect();
            paths.retain(|pid, _| alive.contains(pid)); // process ids get reused

            let day = rules::now().unix / 86400;
            {
                let mut live = lock(&self.live);
                let mut rates: HashMap<String, Bytes> = HashMap::new();
                for (app, b) in traffic {
                    live.history.add(day, &app, b);
                    rates.entry(app).or_default().add(Bytes { down: b.down / EVERY, up: b.up / EVERY });
                }
                live.rates = rates;
                live.conns = listed;
                ticks += 1;
                if ticks % 30 == 0 {
                    let _ = save("traffic.json", &live.history);
                }
            }
            std::thread::sleep(Duration::from_secs(EVERY));
        }
    }

    pub fn connections(&self) -> Vec<(net::Conn, String)> {
        lock(&self.live).conns.clone()
    }

    pub fn log_entries(&self) -> Vec<LogEntry> {
        lock(&self.live).log.iter().cloned().collect()
    }

    pub fn clear_log(&self) {
        let mut live = lock(&self.live);
        live.log.clear();
        live.seen.clear();
    }

    /// Traffic per program over the last `days` days, with the current rate.
    pub fn statistics(&self, days: u64) -> Vec<(String, Bytes, Bytes)> {
        let live = lock(&self.live);
        live.history
            .sum(rules::now().unix / 86400, days)
            .into_iter()
            .map(|(app, total)| {
                let rate = live.rates.get(&app).copied().unwrap_or_default();
                (app, total, rate)
            })
            .collect()
    }
}

/// A rule for a whole program: no address, port or schedule limits it.
fn plain(r: &Rule) -> bool {
    r.remote.is_empty() && r.ports.is_empty() && r.protocol == rules::Proto::Any && r.schedule.is_none()
}

/// Whether the connection was only dropped because nothing allowed it. These are the names of
/// Windows' own default filters; a rule's filter carries the rule's name.
fn by_default(filter: &str, inbound: bool) -> bool {
    if inbound {
        matches!(filter, "Query User" | "Default Inbound")
    } else {
        filter == "Default Outbound"
    }
}

/// Puts the firewall back: for the uninstaller.
pub fn cleanup_for_uninstall() {
    let mut cfg: Config = load("engine.json");
    if Engine::restore(&mut cfg).is_ok() {
        cfg.ask = false;
        let _ = save("engine.json", &cfg);
    }
    let _ = fw::sync_specs(rules::NAME_PREFIX, &[]);
    traffic::stop();
}

/// Name of a program for lists: the file name.
pub fn file_name(path: &str) -> String {
    Path::new(path).file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| path.to_string())
}

#[cfg(test)]
mod com_tests {
    use super::*;
    use std::sync::mpsc::Receiver;

    #[test]
    fn only_default_drops_are_asked_about() {
        assert!(by_default("Default Outbound", false) && by_default("Query User", true));
        for other in ["PSFirewallBlock_a_1_Outbound", "FWM_Rule_1", "NordVPN DNS Leak Protection - DNS block", ""] {
            assert!(!by_default(other, false) && !by_default(other, true), "{other}");
        }
    }

    /// Puts the firewall back even when an assertion fails in between.
    struct Restore(Config, bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            let _ = Engine::restore(&mut self.0);
            let _ = fw::sync_specs("FWM_Probe_", &[]);
            if !self.1 {
                if let Some(f) = data_file("engine.json") {
                    let _ = std::fs::remove_file(f);
                }
            }
        }
    }

    fn drop_of(rx: &Receiver<wfp::Drop>, exe: &str) -> wfp::Drop {
        let end = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let d = rx.recv_timeout(end.saturating_duration_since(std::time::Instant::now())).expect("no drop event");
            if d.app.to_lowercase().ends_with(exe) && !d.inbound {
                return d;
            }
        }
    }

    /// Needs an elevated shell and network. Blocks unknown programs for about a second.
    #[test]
    #[ignore]
    fn ask_mode_blocks_reports_and_allows() {
        let dir = std::env::temp_dir().join(format!("fwm_probe_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let probe = dir.join("fwm_probe.exe");
        std::fs::copy(std::env::var("SystemRoot").unwrap() + r"\System32\curl.exe", &probe).unwrap();
        let online = || {
            Command::new(&probe).args(["-s", "-o", "NUL", "--max-time", "5", "http://1.1.1.1/"]).status().unwrap().success()
        };
        let (tx, rx) = channel();
        wfp::subscribe(tx).unwrap();
        assert!(online(), "no network to test with");

        let existed = data_file("engine.json").is_some_and(|f| f.exists());
        let before = fw::defaults().unwrap();
        let mut guard = Restore(Config::default(), existed);
        Engine::apply_ask(&mut guard.0).unwrap();
        assert!(!online(), "unknown program got through");
        let d = drop_of(&rx, "fwm_probe.exe");
        println!("default drop by filter {:?}, {}:{}", d.filter, d.remote, d.remote_port);
        assert_eq!((d.remote_port, d.protocol), (80, 6));
        assert_eq!(d.filter, "Default Outbound");
        assert!(net::dos_path(&d.app, &net::device_map()).is_some_and(|p| fw::path_key(&p) == fw::path_key(&probe.to_string_lossy())));

        let rule = |name: &str, allow| fw::Spec {
            name: format!("FWM_Probe_{name}"),
            app: probe.to_string_lossy().into_owned(),
            service: String::new(),
            inbound: false,
            allow,
            protocol: rules::Proto::Any,
            remote: String::new(),
            ports: String::new(),
        };
        fw::add_spec(&rule("Allow", true)).unwrap();
        assert!(online(), "allow rule did not help");
        while rx.try_recv().is_ok() {}
        fw::add_spec(&rule("Block", false)).unwrap();
        assert!(!online(), "block rule did not win");
        let d = drop_of(&rx, "fwm_probe.exe");
        println!("rule drop by filter {:?}", d.filter);
        assert!(d.filter.starts_with("FWM_"), "rule drops must be recognisable");

        drop(guard);
        assert_eq!(fw::defaults().unwrap(), before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Needs an elevated shell and network.
    #[test]
    #[ignore]
    fn traffic_is_counted_per_process() {
        let counter = traffic::start().unwrap();
        std::thread::sleep(Duration::from_secs(1));
        let mut child = Command::new("curl.exe").args(["-s", "-o", "NUL", "http://1.1.1.1/"]).spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        std::thread::sleep(Duration::from_secs(4));
        let got = lock(&counter).get(&pid).copied().unwrap_or_default();
        traffic::stop();
        println!("counted {got:?}");
        assert!(got.up > 0 && got.down > 0);
    }
}

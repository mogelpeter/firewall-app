//! Bytes sent and received per program (TCP and UDP), from the kernel's network event trace,
//! kept per day.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::System::Diagnostics::Etw::*;

const SESSION: &str = "FirewallManagerNet";
/// Microsoft-Windows-Kernel-Network
const PROVIDER: GUID = GUID::from_u128(0x7DD42A49_5329_4832_8DFD_43D979153A88);
const KEEP_DAYS: u64 = 30;

#[derive(Serialize, Deserialize, Clone, Copy, Default, Debug, PartialEq)]
pub struct Bytes {
    pub down: u64,
    pub up: u64,
}

impl Bytes {
    pub fn add(&mut self, o: Bytes) {
        self.down += o.down;
        self.up += o.up;
    }
    pub fn total(&self) -> u64 {
        self.down + self.up
    }
}

/// day number (unix time / 86400) -> program path -> bytes
#[derive(Serialize, Deserialize, Default)]
pub struct History(pub BTreeMap<u64, HashMap<String, Bytes>>);

impl History {
    pub fn add(&mut self, day: u64, app: &str, b: Bytes) {
        self.0.entry(day).or_default().entry(app.to_string()).or_default().add(b);
        let first = day.saturating_sub(KEEP_DAYS - 1);
        self.0.retain(|&d, _| d >= first);
    }

    /// Sum per program over the last `days` days, biggest first.
    pub fn sum(&self, today: u64, days: u64) -> Vec<(String, Bytes)> {
        let mut all: HashMap<&str, Bytes> = HashMap::new();
        for (_, apps) in self.0.range(today.saturating_sub(days - 1)..=today) {
            for (app, b) in apps {
                all.entry(app).or_default().add(*b);
            }
        }
        let mut v: Vec<_> = all.into_iter().map(|(a, b)| (a.to_string(), b)).collect();
        v.sort_by(|a, b| b.1.total().cmp(&a.1.total()).then_with(|| a.0.cmp(&b.0)));
        v
    }
}

/// Bytes per process id since the last `take`.
pub type Counter = Arc<Mutex<HashMap<u32, Bytes>>>;

unsafe extern "system" fn on_record(record: *mut EVENT_RECORD) {
    let Some(r) = record.as_ref() else { return };
    let id = r.EventHeader.EventDescriptor.Id;
    // send / receive for TCPv4, TCPv6, UDPv4, UDPv6
    let up = matches!(id, 10 | 26 | 42 | 58);
    if !up && !matches!(id, 11 | 27 | 43 | 59) {
        return;
    }
    let v6 = matches!(id, 26 | 27 | 58 | 59);
    let len = r.UserDataLength as usize;
    if r.UserData.is_null() || len < 8 + if v6 { 16 } else { 4 } {
        return;
    }
    // layout: pid u32, size u32, destination address, ...
    let data = std::slice::from_raw_parts(r.UserData as *const u8, len);
    let loopback = if v6 { data[8..23].iter().all(|&b| b == 0) && data[23] == 1 } else { data[8] == 127 };
    if loopback {
        return;
    }
    let pid = u32::from_le_bytes(data[0..4].try_into().unwrap_or_default());
    let size = u32::from_le_bytes(data[4..8].try_into().unwrap_or_default()) as u64;
    let counter = &*(r.UserContext as *const Mutex<HashMap<u32, Bytes>>);
    if let Ok(mut c) = counter.lock() {
        let b = c.entry(pid).or_default();
        if up {
            b.up += size;
        } else {
            b.down += size;
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// Trace properties followed by room for the session name, as the API wants it.
fn properties() -> Vec<u64> {
    let size = size_of::<EVENT_TRACE_PROPERTIES>() + 512;
    let mut buf = vec![0u64; size / 8 + 1];
    let p = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    unsafe {
        (*p).Wnode.BufferSize = (buf.len() * 8) as u32;
        (*p).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*p).Wnode.ClientContext = 1;
        (*p).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        (*p).LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
    }
    buf
}

/// Ends the trace session, also one left over from a killed copy of the app.
pub fn stop() {
    let mut props = properties();
    let name = wide(SESSION);
    unsafe {
        let _ = ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(name.as_ptr()),
            props.as_mut_ptr().cast(),
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}

/// Starts counting; the returned counter fills while the app runs.
pub fn start() -> Result<Counter, String> {
    stop();
    let counter = Counter::default();
    let mut name = wide(SESSION);
    let mut props = properties();
    unsafe {
        let mut session = CONTROLTRACE_HANDLE::default();
        StartTraceW(&mut session, PCWSTR(name.as_ptr()), props.as_mut_ptr().cast())
            .ok()
            .map_err(|e| format!("Traffic statistics not available: {e}"))?;
        // IPv4 and IPv6 keywords
        EnableTraceEx2(session, &PROVIDER, EVENT_CONTROL_CODE_ENABLE_PROVIDER.0, 5, 0x30, 0, 0, None)
            .ok()
            .map_err(|e| format!("Traffic statistics not available: {e}"))?;
        let mut log = EVENT_TRACE_LOGFILEW { LoggerName: PWSTR(name.as_mut_ptr()), ..Default::default() };
        log.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        log.Anonymous2.EventRecordCallback = Some(on_record);
        // one reference is kept for the callback for the life of the process
        log.Context = Arc::into_raw(counter.clone()) as *mut _;
        let trace = OpenTraceW(&mut log);
        if trace.Value == u64::MAX {
            return Err("Traffic statistics not available: the event trace could not be opened".into());
        }
        std::thread::spawn(move || {
            let _ = ProcessTrace(&[trace], None, None);
        });
    }
    Ok(counter)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_sums_ranges_and_forgets_old_days() {
        let mut h = History::default();
        h.add(100, "a", Bytes { down: 1, up: 2 });
        h.add(110, "a", Bytes { down: 10, up: 0 });
        h.add(110, "b", Bytes { down: 100, up: 0 });
        assert_eq!(h.sum(110, 1), vec![("b".into(), Bytes { down: 100, up: 0 }), ("a".into(), Bytes { down: 10, up: 0 })]);
        assert_eq!(h.sum(110, 30)[1].1, Bytes { down: 11, up: 2 });
        h.add(131, "a", Bytes::default());
        assert!(!h.0.contains_key(&100) && h.0.contains_key(&110));
    }
}

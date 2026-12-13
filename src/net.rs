//! What is on the network right now: the connection tables and the program behind each process.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
    MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
const TCP_LISTEN: u32 = 2;
const TCP_ESTABLISHED: u32 = 5;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Conn {
    pub pid: u32,
    pub tcp: bool,
    pub local: (IpAddr, u16),
    /// None for listening TCP and for UDP sockets
    pub remote: Option<(IpAddr, u16)>,
    pub listening: bool,
    pub established: bool,
}

/// Full path of a process; "System" for the kernel, empty when it cannot be read.
pub fn process_path(pid: u32) -> String {
    if pid == 4 {
        return "System".into();
    }
    unsafe {
        let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else { return String::new() };
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len).is_ok();
        let _ = CloseHandle(h);
        if ok {
            String::from_utf16_lossy(&buf[..len as usize])
        } else {
            String::new()
        }
    }
}

/// `\device\harddiskvolume3` -> `C:` for every drive letter.
pub fn device_map() -> HashMap<String, String> {
    let mut map = HashMap::new();
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let name: Vec<u16> = drive.encode_utf16().chain([0]).collect();
        let mut buf = [0u16; 512];
        let n = unsafe { QueryDosDeviceW(PCWSTR(name.as_ptr()), Some(&mut buf)) };
        if n > 0 {
            let target: String = String::from_utf16_lossy(&buf[..n as usize]).chars().take_while(|&c| c != '\0').collect();
            map.insert(target.to_lowercase(), drive);
        }
    }
    map
}

/// Turns the kernel path the filtering platform reports into a normal one.
pub fn dos_path(device: &str, map: &HashMap<String, String>) -> Option<String> {
    if device.eq_ignore_ascii_case("system") {
        return Some("System".into());
    }
    let lower = device.to_lowercase();
    map.iter().find_map(|(dev, drive)| {
        let rest = lower.strip_prefix(dev.as_str())?;
        rest.starts_with('\\').then(|| format!("{drive}{}", &device[device.len() - rest.len()..]))
    })
}

/// The path spelled as on disk (the kernel reports it in lower case).
pub fn real_case(path: &str) -> String {
    match std::fs::canonicalize(path) {
        Ok(p) => {
            let s = p.to_string_lossy();
            s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
        }
        Err(_) => path.to_string(),
    }
}

fn port(raw: u32) -> u16 {
    u16::from_be(raw as u16)
}

fn v4(raw: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes()))
}

fn v6(raw: [u8; 16]) -> IpAddr {
    IpAddr::V6(Ipv6Addr::from(raw))
}

/// Calls one of the two table functions and returns its rows.
fn table<Row: Copy>(get: impl Fn(Option<*mut core::ffi::c_void>, &mut u32) -> u32) -> Vec<Row> {
    let mut size = 0u32;
    get(None, &mut size);
    for _ in 0..4 {
        // u64 storage keeps the table aligned
        let mut buf = vec![0u64; (size as usize + 4096) / 8 + 1];
        size = (buf.len() * 8) as u32;
        if get(Some(buf.as_mut_ptr().cast()), &mut size) != 0 {
            continue; // the table grew, try again with the new size
        }
        let count = unsafe { *(buf.as_ptr() as *const u32) } as usize;
        // rows start after the u32 count, at their own alignment
        let offset = size_of::<u32>().next_multiple_of(align_of::<Row>());
        let rows = unsafe { (buf.as_ptr() as *const u8).add(offset) } as *const Row;
        return unsafe { std::slice::from_raw_parts(rows, count) }.to_vec();
    }
    Vec::new()
}

pub fn connections() -> Vec<Conn> {
    let tcp = |family| move |p, s: &mut u32| unsafe { GetExtendedTcpTable(p, s, false, family, TCP_TABLE_OWNER_PID_ALL, 0) };
    let udp = |family| move |p, s: &mut u32| unsafe { GetExtendedUdpTable(p, s, false, family, UDP_TABLE_OWNER_PID, 0) };
    let tcp_conn = |pid, state: u32, local, remote| Conn {
        pid,
        tcp: true,
        local,
        remote: (state != TCP_LISTEN).then_some(remote),
        listening: state == TCP_LISTEN,
        established: state == TCP_ESTABLISHED,
    };
    let udp_conn = |pid, local| Conn { pid, tcp: false, local, remote: None, listening: true, established: false };

    let mut out = Vec::new();
    for r in table::<MIB_TCPROW_OWNER_PID>(tcp(AF_INET)) {
        out.push(tcp_conn(r.dwOwningPid, r.dwState, (v4(r.dwLocalAddr), port(r.dwLocalPort)), (v4(r.dwRemoteAddr), port(r.dwRemotePort))));
    }
    for r in table::<MIB_TCP6ROW_OWNER_PID>(tcp(AF_INET6)) {
        out.push(tcp_conn(r.dwOwningPid, r.dwState, (v6(r.ucLocalAddr), port(r.dwLocalPort)), (v6(r.ucRemoteAddr), port(r.dwRemotePort))));
    }
    for r in table::<MIB_UDPROW_OWNER_PID>(udp(AF_INET)) {
        out.push(udp_conn(r.dwOwningPid, (v4(r.dwLocalAddr), port(r.dwLocalPort))));
    }
    for r in table::<MIB_UDP6ROW_OWNER_PID>(udp(AF_INET6)) {
        out.push(udp_conn(r.dwOwningPid, (v6(r.ucLocalAddr), port(r.dwLocalPort))));
    }
    out
}

pub fn endpoint((ip, port): (IpAddr, u16)) -> String {
    std::net::SocketAddr::new(ip, port).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_paths_become_drive_paths() {
        let map = HashMap::from([(r"\device\harddiskvolume3".to_string(), "C:".to_string())]);
        assert_eq!(dos_path(r"\device\harddiskvolume3\windows\a.exe", &map).unwrap(), r"C:\windows\a.exe");
        assert_eq!(dos_path(r"\device\harddiskvolume33\a.exe", &map), None);
        assert_eq!(dos_path("System", &map).unwrap(), "System");
        assert!(!device_map().is_empty());
    }

    #[test]
    fn own_connection_is_listed() {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        let _client = std::net::TcpStream::connect(addr).unwrap();
        let me = std::process::id();
        let all = connections();
        assert!(all.iter().any(|c| c.pid == me && c.listening && c.local.1 == addr.port()));
        assert!(all.iter().any(|c| c.pid == me && c.established && c.remote == Some((addr.ip(), addr.port()))));
        assert!(process_path(me).to_lowercase().ends_with(".exe"));
    }
}

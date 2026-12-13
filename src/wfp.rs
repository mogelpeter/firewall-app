//! Blocked connections as they happen, from the Windows Filtering Platform. Needs admin rights.

use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::mpsc::Sender;

use windows::core::PCWSTR;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;

/// One connection the firewall dropped.
#[derive(Clone, Debug)]
pub struct Drop {
    /// kernel path of the program (`\device\...`) or "System"
    pub app: String,
    pub inbound: bool,
    pub protocol: u8,
    pub remote: IpAddr,
    pub remote_port: u16,
    pub local_port: u16,
    /// name of the filter that dropped it; a firewall rule's filter carries the rule name
    pub filter: String,
}

struct Context {
    engine: HANDLE,
    tx: Sender<Drop>,
}

unsafe fn filter_name(engine: HANDLE, id: u64) -> String {
    let mut filter: *mut FWPM_FILTER0 = std::ptr::null_mut();
    if FwpmFilterGetById0(engine, id, &mut filter) != 0 || filter.is_null() {
        return String::new();
    }
    let name = (*filter).displayData.name;
    let name = if name.is_null() { String::new() } else { name.to_string().unwrap_or_default() };
    FwpmFreeMemory0(&mut (filter as *mut c_void));
    name
}

unsafe extern "system" fn on_event(context: *mut c_void, event: *const FWPM_NET_EVENT2) {
    let (Some(ctx), Some(e)) = ((context as *const Context).as_ref(), event.as_ref()) else { return };
    if e.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP {
        return;
    }
    let Some(drop) = e.Anonymous.classifyDrop.as_ref() else { return };
    let h = &e.header;
    let has = |flag: u32| h.flags & flag != 0;
    if drop.isLoopback.as_bool() || !has(FWPM_NET_EVENT_FLAG_APP_ID_SET) || h.appId.data.is_null() {
        return;
    }
    // FWP_DIRECTION: 0 / 0x3901 outbound, 1 / 0x3900 inbound, anything else is forwarding
    let inbound = match drop.msFwpDirection {
        1 | 0x3900 => true,
        0 | 0x3901 => false,
        _ => return,
    };
    let wide = std::slice::from_raw_parts(h.appId.data as *const u16, h.appId.size as usize / 2);
    let app = String::from_utf16_lossy(wide).trim_end_matches('\0').to_string();
    let remote = if h.ipVersion == FWP_IP_VERSION_V6 {
        IpAddr::V6(Ipv6Addr::from(h.Anonymous2.remoteAddrV6.byteArray16))
    } else {
        IpAddr::V4(Ipv4Addr::from(h.Anonymous2.remoteAddrV4))
    };
    let _ = ctx.tx.send(Drop {
        app,
        inbound,
        protocol: h.ipProtocol,
        remote,
        remote_port: h.remotePort,
        local_port: h.localPort,
        filter: filter_name(ctx.engine, drop.filterId),
    });
}

/// Sends every dropped connection to `tx` for the rest of the process' life.
pub fn subscribe(tx: Sender<Drop>) -> Result<(), String> {
    let check = |what: &str, code: u32| if code == 0 { Ok(()) } else { Err(format!("{what} failed ({code:#x})")) };
    unsafe {
        let mut engine = HANDLE::default();
        const RPC_C_AUTHN_WINNT: u32 = 10;
        check("FwpmEngineOpen", FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut engine))?;
        let mut on = FWP_VALUE0 { r#type: FWP_UINT32, ..Default::default() };
        on.Anonymous.uint32 = 1;
        check("Enabling net events", FwpmEngineSetOption0(engine, FWPM_ENGINE_COLLECT_NET_EVENTS, &on))?;
        // lives as long as the subscription, which is as long as the process
        let context = Box::into_raw(Box::new(Context { engine, tx }));
        let subscription = FWPM_NET_EVENT_SUBSCRIPTION0::default();
        let mut events = HANDLE::default();
        // version 1 delivers FWPM_NET_EVENT2; with version 2 the event type did not line up
        check(
            "FwpmNetEventSubscribe",
            FwpmNetEventSubscribe1(engine, &subscription, Some(on_event), Some(context as *const c_void), &mut events),
        )
    }
}

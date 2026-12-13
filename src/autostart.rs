//! "Start with Windows". The app needs administrator rights, so a `Run` registry entry would not
//! work; a logon task with highest privileges starts it without a UAC prompt. The task itself is
//! the setting: it exists or it does not.

use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

/// Argument the logon task passes, so the app starts out of the way.
pub const ARG: &str = "--tray";
const TASK: &str = "FirewallManager";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// schtasks.exe by full path: this process is elevated, so nothing is looked up via PATH.
fn schtasks(args: &[&str]) -> Result<(), String> {
    use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut buf = [0u16; 260];
    let n = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
    let exe = PathBuf::from(String::from_utf16_lossy(&buf[..n.min(buf.len())])).join("schtasks.exe");
    let out = Command::new(exe)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Task definition. `schtasks /Create /SC` alone would not start on battery and would end the app
/// after three days.
fn task_xml(exe: &str, user: &str) -> String {
    let (exe, user) = (escape(exe), escape(user));
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <LogonTrigger><UserId>{user}</UserId></LogonTrigger>
  </Triggers>
  <Principals>
    <Principal><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
  </Settings>
  <Actions>
    <Exec><Command>{exe}</Command><Arguments>{ARG}</Arguments></Exec>
  </Actions>
</Task>
"#
    )
}

pub fn is_enabled() -> bool {
    schtasks(&["/Query", "/TN", TASK]).is_ok()
}

pub fn set(on: bool) -> Result<(), String> {
    if !on {
        return schtasks(&["/Delete", "/TN", TASK, "/F"]);
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let user = format!(
        "{}\\{}",
        std::env::var("USERDOMAIN").map_err(|e| e.to_string())?,
        std::env::var("USERNAME").map_err(|e| e.to_string())?
    );
    // written to the admin-only data folder, so nobody can swap the definition before it is read
    let file = crate::fw::secure_dir().ok_or("data folder not available")?.join("autostart.xml");
    let xml = task_xml(&exe.to_string_lossy(), &user);
    let utf16: Vec<u8> = std::iter::once(0xFEFF).chain(xml.encode_utf16()).flat_map(u16::to_le_bytes).collect();
    std::fs::write(&file, utf16).map_err(|e| e.to_string())?;
    let r = schtasks(&["/Create", "/TN", TASK, "/XML", &file.to_string_lossy(), "/F"]);
    let _ = std::fs::remove_file(&file);
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_runs_elevated_without_time_or_battery_limits() {
        let x = task_xml(r"C:\A & B\app.exe", r"PC\me");
        assert!(x.contains(r"<Command>C:\A &amp; B\app.exe</Command>"));
        assert!(x.contains("<Arguments>--tray</Arguments>"));
        assert!(x.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(x.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(x.contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"));
    }

    /// Needs an elevated shell and no real autostart task: `cargo test -- --ignored`
    #[test]
    #[ignore]
    fn task_roundtrip() {
        assert!(!is_enabled(), "autostart is already on; not touching it");
        set(true).unwrap();
        assert!(is_enabled());
        set(false).unwrap();
        assert!(!is_enabled());
    }
}

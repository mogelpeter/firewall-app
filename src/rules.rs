//! Rules made on the Rules page or from the connection popup: allow or block, optionally limited
//! to addresses/ports, a duration or a weekly schedule.

use serde::{Deserialize, Serialize};

pub const NAME_PREFIX: &str = "FWM_Rule_";

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Default)]
pub enum Proto {
    #[default]
    Any,
    Tcp,
    Udp,
}

impl Proto {
    pub fn label(self) -> &'static str {
        match self {
            Proto::Any => "Any",
            Proto::Tcp => "TCP",
            Proto::Udp => "UDP",
        }
    }
}

/// Weekly time window. `from > to` runs past midnight and belongs to the day it starts on.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
pub struct Schedule {
    /// bit 0 = Monday .. bit 6 = Sunday
    pub days: u8,
    /// minutes after midnight
    pub from: u16,
    pub to: u16,
}

impl Schedule {
    pub fn contains(&self, weekday: u8, minute: u16) -> bool {
        let day = |d: u8| self.days & (1 << (d % 7)) != 0;
        if self.from <= self.to {
            day(weekday) && minute >= self.from && minute < self.to
        } else {
            (day(weekday) && minute >= self.from) || (day(weekday + 6) && minute < self.to)
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(default)]
pub struct Rule {
    pub id: u64,
    /// full path, "System", or empty for every program
    pub app: String,
    pub inbound: bool,
    pub allow: bool,
    pub protocol: Proto,
    /// remote addresses / CIDR ranges, comma separated; empty = any
    pub remote: String,
    /// remote ports (outgoing) or local ports (incoming); empty = any
    pub ports: String,
    /// unix seconds after which the rule is deleted
    pub until: Option<u64>,
    pub schedule: Option<Schedule>,
    pub disabled: bool,
}

/// Local wall-clock time, as far as schedules need it.
#[derive(Clone, Copy)]
pub struct Now {
    pub unix: u64,
    /// 0 = Monday
    pub weekday: u8,
    pub minute: u16,
}

pub fn now() -> Now {
    let t = unsafe { windows::Win32::System::SystemInformation::GetLocalTime() };
    Now {
        unix: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        weekday: ((t.wDayOfWeek + 6) % 7) as u8, // Windows counts from Sunday
        minute: t.wHour * 60 + t.wMinute,
    }
}

impl Rule {
    pub fn fw_name(&self) -> String {
        format!("{NAME_PREFIX}{}", self.id)
    }

    pub fn expired(&self, now: Now) -> bool {
        self.until.is_some_and(|u| now.unix >= u)
    }

    /// Whether the rule belongs in the firewall right now.
    pub fn active(&self, now: Now) -> bool {
        !self.disabled && !self.expired(now) && self.schedule.is_none_or(|s| s.contains(now.weekday, now.minute))
    }

    /// Rules limited in time only mean something while the app runs to remove them again.
    pub fn timed(&self) -> bool {
        self.until.is_some() || self.schedule.is_some()
    }

    pub fn validate(&self) -> Result<(), String> {
        if !self.app.is_empty() && self.app != "System" && !std::path::Path::new(&self.app).is_absolute() {
            return Err("Program must be a full path (or empty for every program).".into());
        }
        if !self.ports.is_empty() {
            if self.protocol == Proto::Any {
                return Err("Ports need TCP or UDP.".into());
            }
            let ok = self.ports.split(',').all(|p| {
                let mut it = p.trim().splitn(2, '-');
                it.all(|n| n.trim().parse::<u16>().is_ok_and(|n| n > 0))
            });
            if !ok {
                return Err("Ports look like 443 or 80,443 or 1000-2000.".into());
            }
        }
        if !self.remote.chars().all(|c| c.is_ascii_hexdigit() || ".:/,- ".contains(c)) {
            return Err("Addresses look like 1.2.3.4, 10.0.0.0/8 or 2001:db8::/32, comma separated.".into());
        }
        if !self.allow && self.app.is_empty() && self.remote.is_empty() && self.ports.is_empty() {
            return Err("This would block every program. Choose a program, address or port.".into());
        }
        if self.schedule.is_some_and(|s| s.days == 0 || s.from == s.to) {
            return Err("The schedule needs at least one day and two different times.".into());
        }
        Ok(())
    }
}

/// "HH:MM" to minutes after midnight.
pub fn parse_time(s: &str) -> Option<u16> {
    let (h, m) = s.trim().split_once(':')?;
    let (h, m): (u16, u16) = (h.parse().ok()?, m.parse().ok()?);
    (h < 24 && m < 60).then_some(h * 60 + m)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(weekday: u8, minute: u16) -> Now {
        Now { unix: 1000, weekday, minute }
    }

    #[test]
    fn schedule_within_a_day() {
        let s = Schedule { days: 0b0000001, from: 60, to: 120 };
        assert!(s.contains(0, 60) && s.contains(0, 119));
        assert!(!s.contains(0, 120) && !s.contains(0, 59) && !s.contains(1, 90));
    }

    #[test]
    fn schedule_past_midnight_belongs_to_the_start_day() {
        let s = Schedule { days: 0b1000000, from: 22 * 60, to: 6 * 60 }; // Sunday night
        assert!(s.contains(6, 23 * 60));
        assert!(s.contains(0, 5 * 60)); // Monday morning
        assert!(!s.contains(6, 5 * 60) && !s.contains(0, 23 * 60));
    }

    #[test]
    fn expiry_and_disable() {
        let mut r = Rule { until: Some(1001), ..Default::default() };
        assert!(r.active(at(0, 0)));
        r.until = Some(1000);
        assert!(!r.active(at(0, 0)) && r.expired(at(0, 0)));
        r = Rule { disabled: true, ..Default::default() };
        assert!(!r.active(at(0, 0)));
    }

    #[test]
    fn validation() {
        let ok = Rule { app: r"C:\a.exe".into(), protocol: Proto::Tcp, ports: "80, 1000-2000".into(), remote: "10.0.0.0/8,::1".into(), ..Default::default() };
        assert_eq!(ok.validate(), Ok(()));
        assert!(Rule::default().validate().is_err(), "blocking everything");
        assert!(Rule { allow: true, ..Default::default() }.validate().is_ok());
        assert!(Rule { protocol: Proto::Any, ..ok.clone() }.validate().is_err());
        assert!(Rule { ports: "70000".into(), ..ok.clone() }.validate().is_err());
        assert!(Rule { remote: "example.com".into(), ..ok.clone() }.validate().is_err());
        assert!(Rule { app: "a.exe".into(), ..ok }.validate().is_err());
    }

    #[test]
    fn times() {
        assert_eq!(parse_time("08:30"), Some(510));
        assert_eq!(parse_time("24:00"), None);
        assert_eq!(parse_time("x"), None);
    }
}

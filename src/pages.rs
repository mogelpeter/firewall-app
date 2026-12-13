//! The Connections, Rules and Statistics pages.

use std::path::PathBuf;

use eframe::egui::{self, RichText};

use crate::engine::{file_name, Engine};
use crate::rules::{parse_time, Proto, Rule, Schedule};
use crate::traffic::Bytes;
use crate::{bold, card, column, net, page_header, path_label, primary, table_row, ACCENT, BAD, INFO, MUTED, OK, PANEL, WARN};

const DAYS: [&str; 7] = ["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"];
const DURATIONS: [(&str, Option<u64>); 4] =
    [("Permanent", None), ("15 minutes", Some(900)), ("1 hour", Some(3600)), ("24 hours", Some(86400))];
const ROW_H: f32 = 30.0;

#[derive(Default)]
pub struct State {
    pub filter: String,
    show_log: bool,
    form: Form,
    message: Option<(bool, String)>,
    range: usize,
    /// set by "Rule..." to switch to the Rules page
    pub open_rules: bool,
}

struct Form {
    app: String,
    inbound: bool,
    allow: bool,
    protocol: Proto,
    remote: String,
    ports: String,
    duration: usize,
    scheduled: bool,
    days: u8,
    from: String,
    to: String,
}

impl Default for Form {
    fn default() -> Self {
        Form {
            app: String::new(),
            inbound: false,
            allow: false,
            protocol: Proto::Any,
            remote: String::new(),
            ports: String::new(),
            duration: 0,
            scheduled: false,
            days: 0b0011111,
            from: "22:00".into(),
            to: "06:00".into(),
        }
    }
}

impl Form {
    fn rule(&self) -> Result<Rule, String> {
        let schedule = if self.scheduled {
            let time = |s: &str| parse_time(s).ok_or("Times look like 22:00.".to_string());
            Some(Schedule { days: self.days, from: time(&self.from)?, to: time(&self.to)? })
        } else {
            None
        };
        Ok(Rule {
            app: self.app.trim().trim_matches('"').to_string(),
            inbound: self.inbound,
            allow: self.allow,
            protocol: self.protocol,
            remote: self.remote.trim().to_string(),
            ports: self.ports.trim().to_string(),
            until: DURATIONS[self.duration].1.map(|s| crate::rules::now().unix + s),
            schedule,
            ..Default::default()
        })
    }
}

fn size(b: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{b} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

fn cell(ui: &mut egui::Ui, width: f32, text: RichText) {
    column(ui, width, |ui| {
        ui.add(egui::Label::new(text).truncate().selectable(false));
    });
}

fn header(ui: &mut egui::Ui, columns: &[(f32, &str)]) {
    ui.horizontal(|ui| {
        ui.add_space(10.0);
        for &(w, t) in columns {
            cell(ui, w, bold(t, 10.5).color(MUTED));
        }
    });
}

impl State {
    fn say(&mut self, r: Result<(), String>, ok: &str) {
        self.message = Some(match r {
            Ok(()) => (true, ok.to_string()),
            Err(e) => (false, e),
        });
    }

    fn show_message(&self, ui: &mut egui::Ui) {
        if let Some((ok, m)) = &self.message {
            ui.label(RichText::new(m).color(if *ok { OK } else { BAD }));
        }
    }

    pub fn connections(&mut self, ui: &mut egui::Ui, engine: &Engine) {
        page_header(ui, "Connections", "Who is talking to whom, and what was blocked.");
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.show_log, false, "Live");
            ui.selectable_value(&mut self.show_log, true, "Log");
            ui.add(egui::TextEdit::singleline(&mut self.filter).hint_text("Search...").desired_width(220.0));
            if self.show_log && ui.button("Clear log").clicked() {
                engine.clear_log();
            }
        });
        let f = self.filter.to_lowercase();
        let matches = |a: &str, b: &str| f.is_empty() || a.to_lowercase().contains(&f) || b.contains(&f);
        if self.show_log {
            let entries: Vec<_> = engine.log_entries().into_iter().filter(|e| matches(&e.app, &e.remote)).collect();
            let cols = [(70.0, "TIME"), (170.0, "PROGRAM"), (40.0, "DIR"), (44.0, "PROTO"), (70.0, "RESULT"), (260.0, "ADDRESS")];
            header(ui, &cols);
            egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, ROW_H, entries.len(), |ui, range| {
                for e in &entries[range] {
                    let (resp, mut r) = table_row(ui, ROW_H, PANEL, false);
                    cell(&mut r, cols[0].0, RichText::new(&e.time).color(MUTED));
                    cell(&mut r, cols[1].0, RichText::new(file_name(&e.app)));
                    cell(&mut r, cols[2].0, RichText::new(if e.inbound { "In" } else { "Out" }));
                    cell(&mut r, cols[3].0, RichText::new(e.protocol));
                    let (text, color) = if e.blocked { ("Blocked", BAD) } else { ("Allowed", OK) };
                    cell(&mut r, cols[4].0, RichText::new(text).color(color));
                    cell(&mut r, cols[5].0, path_label(&e.remote));
                    resp.on_hover_text(&e.app);
                }
            });
            return;
        }

        let mut conns = engine.connections();
        // pid 0 are closed connections that only wait to time out
        conns.retain(|(c, app)| c.pid != 0 && matches(app, &c.remote.map(net::endpoint).unwrap_or_default()));
        conns.sort_by_cached_key(|(c, app)| (c.remote.is_none(), file_name(app).to_lowercase(), c.local.1));
        let cols = [(170.0, "PROGRAM"), (44.0, "PROTO"), (60.0, "PORT"), (250.0, "REMOTE ADDRESS")];
        header(ui, &cols);
        egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, ROW_H, conns.len(), |ui, range| {
            for (c, app) in &conns[range] {
                let (resp, mut r) = table_row(ui, ROW_H, PANEL, false);
                cell(&mut r, cols[0].0, RichText::new(file_name(app)));
                cell(&mut r, cols[1].0, RichText::new(if c.tcp { "TCP" } else { "UDP" }));
                cell(&mut r, cols[2].0, RichText::new(c.local.1.to_string()).color(MUTED));
                let remote = match c.remote {
                    Some(a) => path_label(&net::endpoint(a)),
                    None => RichText::new("listening").color(MUTED),
                };
                cell(&mut r, cols[3].0, remote);
                if std::path::Path::new(app).is_absolute() || app == "System" {
                    if r.small_button("Rule...").clicked() {
                        self.form = Form {
                            app: app.clone(),
                            remote: c.remote.map(|(ip, _)| ip.to_string()).unwrap_or_default(),
                            ..Default::default()
                        };
                        self.open_rules = true;
                    }
                }
                resp.on_hover_text(app.as_str());
            }
        });
    }

    pub fn rules(&mut self, ui: &mut egui::Ui, engine: &Engine) {
        page_header(ui, "Rules", "Allow or block by program, address and port, for good, for a while or on a schedule.");
        card(ui, PANEL, |ui| {
            let f = &mut self.form;
            ui.horizontal(|ui| {
                ui.label("Program");
                ui.add(egui::TextEdit::singleline(&mut f.app).hint_text("every program").desired_width(430.0));
                if ui.button("Browse...").clicked() {
                    if let Some(p) = rfd::FileDialog::new().add_filter("Executables", &["exe"]).pick_file() {
                        f.app = p.to_string_lossy().into_owned();
                    }
                }
            });
            ui.horizontal(|ui| {
                ui.selectable_value(&mut f.allow, false, "Block");
                ui.selectable_value(&mut f.allow, true, "Allow");
                ui.separator();
                ui.selectable_value(&mut f.inbound, false, "Outgoing");
                ui.selectable_value(&mut f.inbound, true, "Incoming");
                ui.separator();
                for p in [Proto::Any, Proto::Tcp, Proto::Udp] {
                    ui.selectable_value(&mut f.protocol, p, p.label());
                }
            });
            ui.horizontal(|ui| {
                ui.label("Address");
                ui.add(egui::TextEdit::singleline(&mut f.remote).hint_text("any, or 1.2.3.4, 10.0.0.0/8").desired_width(250.0));
                ui.label(if f.inbound { "Local port" } else { "Remote port" });
                ui.add_enabled(
                    f.protocol != Proto::Any,
                    egui::TextEdit::singleline(&mut f.ports).hint_text("any").desired_width(120.0),
                );
            });
            ui.horizontal(|ui| {
                egui::ComboBox::from_id_salt("duration").selected_text(DURATIONS[f.duration].0).show_ui(ui, |ui| {
                    for (i, (label, _)) in DURATIONS.iter().enumerate() {
                        ui.selectable_value(&mut f.duration, i, *label);
                    }
                });
                ui.checkbox(&mut f.scheduled, "Only at certain times");
            });
            if f.scheduled {
                ui.horizontal(|ui| {
                    for (i, d) in DAYS.iter().enumerate() {
                        let bit = 1u8 << i;
                        if ui.selectable_label(f.days & bit != 0, *d).clicked() {
                            f.days ^= bit;
                        }
                    }
                    ui.label("from");
                    ui.add(egui::TextEdit::singleline(&mut f.from).desired_width(48.0));
                    ui.label("to");
                    ui.add(egui::TextEdit::singleline(&mut f.to).desired_width(48.0));
                });
            }
            if ui.add(primary("Add rule")).clicked() {
                let r = self.form.rule().and_then(|r| {
                    if r.protocol == Proto::Any && !r.ports.is_empty() {
                        return Err("Ports need TCP or UDP.".into());
                    }
                    engine.add_rule(r)
                });
                if r.is_ok() {
                    self.form = Form::default();
                }
                self.say(r, "Rule added");
            }
            self.show_message(ui);
            ui.label(
                RichText::new("Timed and scheduled rules apply while the app runs. A block rule always wins over an allow rule.")
                    .color(MUTED)
                    .size(10.5),
            );
        });

        let rules = engine.rules();
        if rules.is_empty() {
            ui.label(RichText::new("No rules yet. Answers from the connection popup appear here too.").color(MUTED));
            return;
        }
        let now = crate::rules::now();
        egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, ROW_H, rules.len(), |ui, range| {
            for rule in &rules[range] {
                let (resp, mut r) = table_row(ui, ROW_H, PANEL, false);
                let (text, color) = if rule.allow { ("Allow", OK) } else { ("Block", BAD) };
                cell(&mut r, 44.0, RichText::new(text).color(color));
                cell(&mut r, 30.0, RichText::new(if rule.inbound { "In" } else { "Out" }));
                cell(&mut r, 150.0, RichText::new(if rule.app.is_empty() { "every program".into() } else { file_name(&rule.app) }));
                let mut target = if rule.remote.is_empty() { "any address".to_string() } else { rule.remote.clone() };
                if !rule.ports.is_empty() {
                    target = format!("{target}, {} {}", rule.protocol.label(), rule.ports);
                } else if rule.protocol != Proto::Any {
                    target = format!("{target}, {}", rule.protocol.label());
                }
                cell(&mut r, 180.0, RichText::new(&target).size(11.0));
                let (state, color) = if rule.disabled {
                    ("Off".to_string(), MUTED)
                } else if let Some(u) = rule.until {
                    (format!("{} min left", u.saturating_sub(now.unix).div_ceil(60)), WARN)
                } else if rule.schedule.is_some() {
                    (if rule.active(now) { "Scheduled, on" } else { "Scheduled, off" }.to_string(), INFO)
                } else {
                    ("Active".to_string(), ACCENT)
                };
                cell(&mut r, 100.0, RichText::new(state).color(color).size(11.0));
                if r.small_button(if rule.disabled { "Enable" } else { "Disable" }).clicked() {
                    let res = engine.toggle_rule(rule.id);
                    self.say(res, "Rule changed");
                }
                if r.small_button("Delete").clicked() {
                    let res = engine.remove_rule(rule.id);
                    self.say(res, "Rule deleted");
                }
                let mut hover = if rule.app.is_empty() { "every program".to_string() } else { rule.app.clone() };
                if let Some(s) = rule.schedule {
                    let days: Vec<_> = DAYS.iter().enumerate().filter(|(i, _)| s.days & (1 << i) != 0).map(|(_, d)| *d).collect();
                    hover += &format!("\n{} {:02}:{:02} to {:02}:{:02}", days.join(" "), s.from / 60, s.from % 60, s.to / 60, s.to % 60);
                }
                resp.on_hover_text(hover);
            }
        });
    }

    pub fn statistics(&mut self, ui: &mut egui::Ui, engine: &Engine) {
        const RANGES: [(&str, u64); 3] = [("Today", 1), ("7 days", 7), ("30 days", 30)];
        page_header(ui, "Statistics", "Data sent and received per program, counted while the app runs.");
        ui.horizontal(|ui| {
            for (i, (label, _)) in RANGES.iter().enumerate() {
                ui.selectable_value(&mut self.range, i, *label);
            }
        });
        let stats = engine.statistics(RANGES[self.range].1);
        let mut all = Bytes::default();
        let mut now = Bytes::default();
        for (_, total, rate) in &stats {
            all.add(*total);
            now.add(*rate);
        }
        card(ui, PANEL, |ui| {
            ui.horizontal(|ui| {
                ui.label(bold(format!("Down {}", size(all.down)), 14.0).color(INFO));
                ui.add_space(16.0);
                ui.label(bold(format!("Up {}", size(all.up)), 14.0).color(ACCENT));
                ui.add_space(16.0);
                ui.label(RichText::new(format!("right now: {}/s down, {}/s up", size(now.down), size(now.up))).color(MUTED));
            });
        });
        let cols = [(190.0, "PROGRAM"), (90.0, "DOWN"), (90.0, "UP"), (90.0, "DOWN/S"), (170.0, "SHARE")];
        header(ui, &cols);
        let biggest = stats.first().map_or(1, |s| s.1.total().max(1));
        egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, ROW_H, stats.len(), |ui, range| {
            for (app, total, rate) in &stats[range] {
                let (resp, mut r) = table_row(ui, ROW_H, PANEL, false);
                cell(&mut r, cols[0].0, RichText::new(file_name(app)));
                cell(&mut r, cols[1].0, RichText::new(size(total.down)));
                cell(&mut r, cols[2].0, RichText::new(size(total.up)));
                cell(&mut r, cols[3].0, RichText::new(format!("{}/s", size(rate.down))).color(MUTED));
                let (bar, _) = r.allocate_exact_size(egui::vec2(cols[4].0, 8.0), egui::Sense::hover());
                r.painter().rect_filled(bar, 4.0, ACCENT.linear_multiply(0.15));
                let mut filled = bar;
                filled.set_width((bar.width() * total.total() as f32 / biggest as f32).max(2.0));
                r.painter().rect_filled(filled, 4.0, ACCENT);
                resp.on_hover_text(app.as_str());
            }
        });
    }
}

/// Used by the drag-and-drop target of the rule form.
pub fn set_program(state: &mut State, path: PathBuf) {
    state.form.app = path.to_string_lossy().into_owned();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(size(512), "512 B");
        assert_eq!(size(1536), "1.5 KB");
        assert_eq!(size(5 * 1024 * 1024), "5.0 MB");
    }

    #[test]
    fn form_builds_a_rule() {
        let f = Form { app: "\"C:\\a.exe\" ".into(), scheduled: true, ..Default::default() };
        let r = f.rule().unwrap();
        assert_eq!(r.app, r"C:\a.exe");
        assert_eq!(r.schedule, Some(Schedule { days: 0b0011111, from: 22 * 60, to: 6 * 60 }));
        assert!(Form { scheduled: true, from: "x".into(), ..Default::default() }.rule().is_err());
    }
}

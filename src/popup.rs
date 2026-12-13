//! The question window in the bottom right corner, laid out like an "info view": the program, its
//! properties, and Ask / Allow / Deny per direction. It is its own small process (`--ask`), so it
//! appears no matter whether the main window is open, minimised or in the tray. Requests arrive
//! on stdin, answers leave on stdout, one JSON object per line.

use std::collections::VecDeque;
use std::io::{BufRead, Write};
use std::sync::mpsc::{channel, Receiver};

use eframe::egui::{self, Color32, RichText};
use serde::{Deserialize, Serialize};

use crate::engine;

pub const ARG: &str = "--ask";
const SIZE: [f32; 2] = [400.0, 475.0];
const MARGIN: f32 = 8.0;

const BACK: Color32 = Color32::from_rgb(34, 34, 34);
const FIELD: Color32 = Color32::from_rgb(56, 56, 56);
const BORDER: Color32 = Color32::from_rgb(80, 80, 80);
const FORE: Color32 = Color32::from_rgb(228, 228, 228);
const DIM: Color32 = Color32::from_rgb(160, 160, 160);
const BLUE: Color32 = Color32::from_rgb(51, 170, 255);
const FRAME_GREEN: Color32 = Color32::from_rgb(139, 195, 74);
const ASK: Color32 = Color32::from_rgb(255, 152, 0);
const ALLOW: Color32 = Color32::from_rgb(124, 179, 66);
const DENY: Color32 = Color32::from_rgb(229, 57, 53);

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Request {
    pub id: u64,
    pub app: String,
    pub inbound: bool,
    pub remote: String,
    pub protocol: String,
    /// existing decision for incoming and outgoing: allowed, denied or none
    #[serde(default)]
    pub states: [Option<bool>; 2],
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
pub enum Choice {
    Allow,
    AllowHour,
    Block,
    Ignore,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Reply {
    pub id: u64,
    pub choice: Choice,
    /// the direction the choice is for
    pub inbound: bool,
}

/// Name, product, version and company from the program file.
fn properties(path: &str) -> [String; 4] {
    use windows::core::{w, HSTRING, PCWSTR};
    use windows::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};

    let mut out: [String; 4] = Default::default();
    let file = HSTRING::from(path);
    unsafe {
        let len = GetFileVersionInfoSizeW(&file, None);
        if len == 0 {
            return out;
        }
        let mut block = vec![0u32; len as usize / 4 + 1]; // aligned storage
        let data = block.as_mut_ptr().cast::<core::ffi::c_void>();
        if GetFileVersionInfoW(&file, None, len, data).is_err() {
            return out;
        }
        let query = |key: PCWSTR| {
            let (mut p, mut n) = (std::ptr::null_mut(), 0u32);
            (VerQueryValueW(data, key, &mut p, &mut n).as_bool() && !p.is_null() && n > 0).then_some((p, n))
        };
        // language and code page of the strings; US English if the file does not say
        let lang = match query(w!("\\VarFileInfo\\Translation")) {
            Some((p, n)) if n >= 4 => {
                let t = std::slice::from_raw_parts(p as *const u16, 2);
                format!("{:04x}{:04x}", t[0], t[1])
            }
            _ => "040904b0".into(),
        };
        for (o, name) in out.iter_mut().zip(["FileDescription", "ProductName", "FileVersion", "CompanyName"]) {
            let key = HSTRING::from(format!("\\StringFileInfo\\{lang}\\{name}"));
            if let Some((p, n)) = query(PCWSTR(key.as_ptr())) {
                let chars = std::slice::from_raw_parts(p as *const u16, n as usize);
                *o = String::from_utf16_lossy(chars).trim_end_matches('\0').trim().to_string();
            }
        }
    }
    out
}

fn open_folder(path: &str) {
    use std::os::windows::process::CommandExt;
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let _ = std::process::Command::new(root + r"\explorer.exe").raw_arg(format!("/select,\"{path}\"")).spawn();
}

struct Popup {
    rx: Receiver<Option<Request>>,
    queue: VecDeque<Request>,
    placed: bool,
    /// request the fields below belong to
    shown: u64,
    /// direction whose Ask / Allow / Deny is open
    inbound: bool,
    states: [Option<bool>; 2],
    info: [String; 4],
    open: [bool; 3],
}

fn reply(id: u64, choice: Choice, inbound: bool) {
    if let Ok(line) = serde_json::to_string(&Reply { id, choice, inbound }) {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    }
}

/// Top left corner for a window of this size: bottom right of the screen, above the taskbar.
fn corner(ctx: &egui::Context, size: egui::Vec2) -> Option<egui::Pos2> {
    use windows::Win32::Foundation::RECT;
    use windows::Win32::UI::WindowsAndMessaging::{SystemParametersInfoW, SPI_GETWORKAREA, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS};
    let mut area = RECT::default();
    unsafe {
        SystemParametersInfoW(SPI_GETWORKAREA, 0, Some(&mut area as *mut _ as *mut _), SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0)).ok()?;
    }
    let scale = ctx.pixels_per_point();
    Some(egui::pos2(
        (area.right as f32 / scale - size.x - MARGIN).max(0.0),
        (area.bottom as f32 / scale - size.y - MARGIN).max(0.0),
    ))
}

fn strong(text: impl Into<String>) -> RichText {
    crate::bold(text, 13.0).color(FORE)
}

fn link(ui: &mut egui::Ui, text: &str) -> bool {
    ui.add(egui::Label::new(RichText::new(text).color(BLUE)).sense(egui::Sense::click()))
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
}

/// Section title with the round fold button.
fn section(ui: &mut egui::Ui, title: &str, open: &mut bool) {
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        let (rect, resp) = ui.allocate_exact_size(egui::vec2(20.0, 20.0), egui::Sense::click());
        let c = rect.center();
        let dir = if *open { -1.0 } else { 1.0 };
        ui.painter().circle_filled(c, 10.0, if resp.hovered() { BORDER } else { FIELD });
        let stroke = egui::Stroke::new(1.8_f32, FORE);
        ui.painter().line_segment([c + egui::vec2(-4.0, -2.0 * dir), c + egui::vec2(0.0, 2.0 * dir)], stroke);
        ui.painter().line_segment([c + egui::vec2(0.0, 2.0 * dir), c + egui::vec2(4.0, -2.0 * dir)], stroke);
        let label = ui.add(egui::Label::new(RichText::new(title).color(FORE).size(13.5)).sense(egui::Sense::click()));
        if resp.clicked() || label.clicked() {
            *open = !*open;
        }
    });
}

#[derive(Clone, Copy, PartialEq)]
enum Mark {
    NotSet,
    Ask,
    Allow,
    Deny,
}

impl Mark {
    fn color(self) -> Color32 {
        match self {
            Mark::NotSet => DIM,
            Mark::Ask => ASK,
            Mark::Allow => ALLOW,
            Mark::Deny => DENY,
        }
    }
    fn label(self) -> &'static str {
        match self {
            Mark::NotSet => "Not set",
            Mark::Ask => "Ask",
            Mark::Allow => "Allow",
            Mark::Deny => "Deny",
        }
    }
}

/// Round symbol and text, painted so no font needs the glyphs.
fn pill(ui: &mut egui::Ui, mark: Mark, width: f32, active: bool) -> bool {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, 26.0), egui::Sense::click());
    let fill = if active || resp.hovered() { FIELD } else { Color32::from_rgb(44, 44, 44) };
    let border = if active { FORE } else { BORDER };
    let p = ui.painter();
    p.rect(rect, 8.0, fill, egui::Stroke::new(1.0_f32, border), egui::StrokeKind::Inside);
    let c = egui::pos2(rect.left() + 16.0, rect.center().y);
    let (dark, line) = (BACK, egui::Stroke::new(1.8_f32, BACK));
    match mark {
        Mark::NotSet => {
            p.circle_stroke(c, 6.5, egui::Stroke::new(1.5_f32, DIM));
        }
        Mark::Ask => {
            p.circle_filled(c, 7.5, ASK);
            p.text(c, egui::Align2::CENTER_CENTER, "?", egui::FontId::proportional(12.0), dark);
        }
        Mark::Allow => {
            p.circle_filled(c, 7.5, ALLOW);
            p.line_segment([c + egui::vec2(-3.5, 0.0), c + egui::vec2(-1.0, 3.0)], line);
            p.line_segment([c + egui::vec2(-1.0, 3.0), c + egui::vec2(3.8, -2.6)], line);
        }
        Mark::Deny => {
            p.circle_filled(c, 7.5, DENY);
            p.line_segment([c + egui::vec2(-2.8, -2.8), c + egui::vec2(2.8, 2.8)], line);
            p.line_segment([c + egui::vec2(-2.8, 2.8), c + egui::vec2(2.8, -2.8)], line);
        }
    }
    let color = if mark == Mark::NotSet { DIM } else { mark.color() };
    let color = if active { color } else if mark == Mark::NotSet { DIM } else { FORE };
    p.text(c + egui::vec2(13.0, 0.0), egui::Align2::LEFT_CENTER, mark.label(), egui::FontId::proportional(13.0), color);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
}

impl Popup {
    fn index(inbound: bool) -> usize {
        usize::from(!inbound)
    }

    /// Draws the window; returns the button pressed.
    fn view(&mut self, ui: &mut egui::Ui, r: &Request) -> Option<Choice> {
        let mut choice = None;
        ui.horizontal(|ui| {
            ui.label(RichText::new("Application").color(BLUE).size(19.0));
            if self.queue.len() > 1 {
                ui.label(RichText::new(format!("+{} more", self.queue.len() - 1)).color(ASK));
            }
        });
        ui.add(egui::Label::new(strong(&r.app)).wrap());
        let what = if r.inbound { "Incoming from" } else { "Outgoing to" };
        ui.label(RichText::new(format!("{what} {} ({})", r.remote, r.protocol)).color(ASK));

        section(ui, "Application properties", &mut self.open[0]);
        if self.open[0] {
            egui::Frame::new().stroke(egui::Stroke::new(1.0_f32, BORDER)).inner_margin(egui::Margin::same(8)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                for (label, value) in ["Name:", "Product:", "Version:", "Company:"].iter().zip(&self.info) {
                    ui.horizontal(|ui| {
                        ui.allocate_ui_with_layout(egui::vec2(72.0, 16.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            ui.set_width(72.0);
                            ui.label(strong(*label));
                        });
                        let value = if value.is_empty() { "-" } else { value };
                        ui.add(egui::Label::new(value).truncate());
                    });
                }
            });
        }

        section(ui, "Rules", &mut self.open[1]);
        if self.open[1] {
            egui::Frame::new().stroke(egui::Stroke::new(1.0_f32, BORDER)).inner_margin(egui::Margin::same(8)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                egui::Grid::new("rules").spacing([10.0, 6.0]).min_col_width(60.0).show(ui, |ui| {
                    for head in ["Type", "In", "Out"] {
                        ui.label(RichText::new(head).color(DIM).strong());
                    }
                    ui.end_row();
                    ui.label(strong("Blocker"));
                    for inbound in [true, false] {
                        let mark = match self.states[Self::index(inbound)] {
                            Some(true) => Mark::Allow,
                            Some(false) => Mark::Deny,
                            None if inbound == r.inbound => Mark::Ask,
                            None => Mark::NotSet,
                        };
                        if pill(ui, mark, 120.0, inbound == self.inbound) {
                            self.inbound = inbound;
                        }
                    }
                    ui.end_row();
                });
                ui.add_space(4.0);
                egui::Frame::new()
                    .stroke(egui::Stroke::new(2.0_f32, FRAME_GREEN))
                    .corner_radius(6)
                    .inner_margin(egui::Margin::same(8))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        let state = self.states[Self::index(self.inbound)];
                        ui.horizontal(|ui| {
                            if pill(ui, Mark::Ask, 78.0, state.is_none()) {
                                choice = Some(Choice::Ignore);
                            }
                            if pill(ui, Mark::Allow, 90.0, state == Some(true)) {
                                choice = Some(Choice::Allow);
                            }
                            if pill(ui, Mark::Deny, 86.0, state == Some(false)) {
                                choice = Some(Choice::Block);
                            }
                        });
                        ui.horizontal(|ui| {
                            let which = if self.inbound { "incoming" } else { "outgoing" };
                            ui.label(RichText::new(which).color(DIM));
                            if link(ui, "Allow for 1 hour") {
                                choice = Some(Choice::AllowHour);
                            }
                        });
                    });
            });
        }

        section(ui, "Tools", &mut self.open[2]);
        if !self.open[2] {
            return choice;
        }
        ui.horizontal(|ui| {
            if link(ui, "Open folder") {
                open_folder(&r.app);
            }
            ui.add_space(8.0);
            if link(ui, "Decide later") {
                // closes this question whichever direction is open
                self.inbound = r.inbound;
                choice = Some(Choice::Ignore);
            }
        });
        choice
    }
}

impl eframe::App for Popup {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.placed {
            // the size including the title bar is known after the first frame
            match ctx.input(|i| i.viewport().outer_rect).and_then(|r| corner(ctx, r.size())) {
                Some(p) => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(p));
                    self.placed = true;
                }
                None => ctx.request_repaint(),
            }
        }
        let mut closed = false;
        while let Ok(m) = self.rx.try_recv() {
            match m {
                Some(r) => self.queue.push_back(r),
                None => closed = true, // the app ended or ask mode was switched off
            }
        }
        // closing the window means "later" for everything waiting
        if ctx.input(|i| i.viewport().close_requested()) {
            for r in self.queue.drain(..) {
                reply(r.id, Choice::Ignore, r.inbound);
            }
        }
        if closed {
            self.queue.clear();
        }

        let front = self.queue.front().cloned();
        if let Some(r) = &front {
            if self.shown != r.id {
                self.shown = r.id;
                self.inbound = r.inbound;
                self.states = r.states;
                self.info = properties(&r.app);
                ctx.send_viewport_cmd(egui::ViewportCommand::Title(format!("Info View - {}", engine::file_name(&r.app))));
            }
        }
        let mut choice = None;
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(BACK).inner_margin(egui::Margin::same(10)))
            .show(ctx, |ui| {
                if let Some(r) = &front {
                    egui::ScrollArea::vertical().show(ui, |ui| choice = self.view(ui, r));
                }
            });
        if let (Some(c), Some(r)) = (choice, front) {
            if self.inbound == r.inbound {
                reply(r.id, c, r.inbound);
                self.queue.pop_front();
            } else if c != Choice::Ignore {
                // the other direction is set on the side; the question stays
                reply(r.id, c, self.inbound);
                self.states[Self::index(self.inbound)] = Some(c != Choice::Block);
            }
        }
        if self.queue.is_empty() && self.placed {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
}

/// Dark grey look with Segoe UI, where Windows has it.
fn style(ctx: &egui::Context) {
    crate::setup_style(ctx);
    let dir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()) + r"\Fonts\";
    if let (Ok(regular), Ok(bold)) = (std::fs::read(format!("{dir}segoeui.ttf")), std::fs::read(format!("{dir}segoeuib.ttf"))) {
        let mut fonts = egui::FontDefinitions::default();
        fonts.font_data.insert("ui".into(), std::sync::Arc::new(egui::FontData::from_owned(regular)));
        fonts.font_data.insert("ui-bold".into(), std::sync::Arc::new(egui::FontData::from_owned(bold)));
        fonts.families.entry(egui::FontFamily::Proportional).or_default().insert(0, "ui".into());
        fonts.families.insert(egui::FontFamily::Name("bold".into()), vec!["ui-bold".into(), "ui".into()]);
        ctx.set_fonts(fonts);
    }
    ctx.style_mut(|s| {
        use egui::{FontFamily::Proportional, FontId, TextStyle::*};
        s.text_styles.insert(Body, FontId::new(13.0, Proportional));
        s.spacing.item_spacing = egui::vec2(8.0, 4.0);
        s.spacing.interact_size.y = 18.0;
        s.visuals.panel_fill = BACK;
        s.visuals.override_text_color = Some(FORE);
    });
}

pub fn run() -> eframe::Result<()> {
    // the first request is waited for, so the window never opens empty
    let mut first = String::new();
    if std::io::stdin().lock().read_line(&mut first).unwrap_or(0) == 0 {
        return Ok(());
    }
    let Ok(first) = serde_json::from_str::<Request>(&first) else { return Ok(()) };
    let title = format!("Info View - {}", engine::file_name(&first.app));

    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size(SIZE)
            .with_title(&title)
            .with_icon(egui::IconData { rgba: include_bytes!("../assets/icon.rgba").to_vec(), width: 64, height: 64 })
            .with_resizable(false)
            .with_maximize_button(false)
            .with_always_on_top()
            .with_active(false),
        persist_window: false,
        ..Default::default()
    };
    eframe::run_native(
        &title,
        opts,
        Box::new(move |cc| {
            style(&cc.egui_ctx);
            cc.egui_ctx.send_viewport_cmd(egui::ViewportCommand::SetTheme(egui::SystemTheme::Dark));
            if let Some(w) = crate::tray::Window::of(cc) {
                w.color_title_bar(BACK, FORE);
            }
            let (tx, rx) = channel();
            let ctx = cc.egui_ctx.clone();
            std::thread::spawn(move || {
                for line in std::io::stdin().lock().lines().map_while(Result::ok) {
                    if let Ok(r) = serde_json::from_str::<Request>(&line) {
                        let _ = tx.send(Some(r));
                        ctx.request_repaint();
                    }
                }
                let _ = tx.send(None);
                ctx.request_repaint();
            });
            Ok(Box::new(Popup {
                rx,
                queue: VecDeque::from([first]),
                placed: false,
                shown: u64::MAX,
                inbound: false,
                states: [None; 2],
                info: Default::default(),
                open: [true; 3],
            }))
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_program_properties() {
        let cmd = std::env::var("SystemRoot").unwrap() + r"\System32\cmd.exe";
        let [name, product, version, company] = properties(&cmd);
        assert!(!name.is_empty() && !product.is_empty() && !version.is_empty());
        assert!(company.contains("Microsoft"), "{company}");
        assert_eq!(properties(r"C:\does\not\exist.exe"), <[String; 4]>::default());
    }
}

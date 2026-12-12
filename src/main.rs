use chrono::Local;
use eframe::egui;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    fs::{self, OpenOptions},
    io::Write,
    net::IpAddr,
    path::Path,
    process::Command,
    sync::mpsc::{self, Receiver, Sender},
    thread,
    time::{Duration, Instant},
};

const CONFIG_FILE: &str = "synoguard.json";
const LOG_FILE: &str = "synoguard-events.log";
const MAX_EVENTS: usize = 500;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Config {
    #[serde(default = "default_interval")]
    interval_seconds: u64,
    #[serde(default = "default_timeout")]
    timeout_seconds: u64,
    #[serde(default)]
    nodes: Vec<Node>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Node {
    name: String,
    address: String,
}

fn default_interval() -> u64 {
    5
}
fn default_timeout() -> u64 {
    2
}

impl Default for Config {
    fn default() -> Self {
        Self {
            interval_seconds: default_interval(),
            timeout_seconds: default_timeout(),
            nodes: Vec::new(),
        }
    }
}

impl Config {
    fn load(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
        let config: Self = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        config.validate()?;
        Ok(config)
    }

    fn save(&self, path: &Path) -> Result<(), String> {
        self.validate()?;
        let raw = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        fs::write(path, raw).map_err(|e| e.to_string())
    }

    fn validate(&self) -> Result<(), String> {
        if self.interval_seconds == 0 {
            return Err("Интервал проверки должен быть больше нуля.".into());
        }
        if self.timeout_seconds == 0 {
            return Err("Таймаут должен быть больше нуля.".into());
        }
        let mut addresses = std::collections::HashSet::new();
        for node in &self.nodes {
            if node.name.trim().is_empty() {
                return Err("У сервера должно быть имя.".into());
            }
            if !valid_address(&node.address) {
                return Err(format!(
                    "Некорректный IP-адрес или имя узла: {}",
                    node.address
                ));
            }
            if !addresses.insert(node.address.to_lowercase()) {
                return Err(format!("Адрес {} уже добавлен.", node.address));
            }
        }
        Ok(())
    }
}

fn valid_address(value: &str) -> bool {
    let value = value.trim();
    if value.is_empty() || value.contains('/') || value.contains(' ') {
        return false;
    }
    if value.parse::<IpAddr>().is_ok() {
        return true;
    }
    if value.len() > 253 {
        return false;
    }
    value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

#[derive(Debug, Clone)]
struct NodeView {
    name: String,
    address: String,
    online: bool,
    latency_ms: Option<u128>,
    checked_at: String,
}

#[derive(Debug, Clone)]
struct LogEntry {
    timestamp: String,
    level: String,
    server: String,
    address: String,
    message: String,
}

enum MonitorMessage {
    Status(NodeView),
    Event(LogEntry),
}

fn probe(node: &Node, timeout: Duration) -> (bool, Option<u128>, Option<String>) {
    let started = Instant::now();
    let mut command = Command::new("ping");
    #[cfg(target_os = "windows")]
    command.args(["-n", "1", "-w", &timeout.as_millis().to_string()]);
    #[cfg(not(target_os = "windows"))]
    command.args(["-c", "1", "-W", &timeout.as_secs().max(1).to_string()]);

    match command.arg(&node.address).output() {
        Ok(output) if output.status.success() => (true, Some(started.elapsed().as_millis()), None),
        Ok(_) => (false, None, None),
        Err(error) => (false, None, Some(error.to_string())),
    }
}

fn start_monitor(initial: Config, tx: Sender<MonitorMessage>) -> Sender<Config> {
    let (config_tx, config_rx) = mpsc::channel::<Config>();
    thread::spawn(move || {
        let mut config = initial;
        let mut previous: HashMap<String, bool> = HashMap::new();
        loop {
            while let Ok(updated) = config_rx.try_recv() {
                config = updated;
            }
            for node in config.nodes.clone() {
                let (online, latency, error) =
                    probe(&node, Duration::from_secs(config.timeout_seconds));
                let checked_at = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
                let view = NodeView {
                    name: node.name.clone(),
                    address: node.address.clone(),
                    online,
                    latency_ms: latency,
                    checked_at: checked_at.clone(),
                };
                let _ = tx.send(MonitorMessage::Status(view));
                let changed = previous
                    .get(&node.address)
                    .map(|old| *old != online)
                    .unwrap_or(true);
                if changed || error.is_some() {
                    let (level, message) = if let Some(error) = error {
                        (
                            "ERROR".to_string(),
                            format!("Не удалось запустить проверку: {error}"),
                        )
                    } else if online {
                        ("INFO".to_string(), "Соединение восстановлено.".to_string())
                    } else {
                        ("WARN".to_string(), "Сервер недоступен.".to_string())
                    };
                    let _ = tx.send(MonitorMessage::Event(LogEntry {
                        timestamp: checked_at,
                        level,
                        server: node.name.clone(),
                        address: node.address.clone(),
                        message,
                    }));
                }
                previous.insert(node.address, online);
            }
            match config_rx.recv_timeout(Duration::from_secs(config.interval_seconds)) {
                Ok(updated) => config = updated,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    });
    config_tx
}

#[derive(PartialEq)]
enum Page {
    Dashboard,
    Servers,
    Events,
}

struct SynoGuardApp {
    config: Config,
    status: HashMap<String, NodeView>,
    events: VecDeque<LogEntry>,
    rx: Receiver<MonitorMessage>,
    config_tx: Sender<Config>,
    page: Page,
    name_input: String,
    address_input: String,
    editing: Option<usize>,
    interval_input: String,
    timeout_input: String,
    filter_input: String,
    error: Option<String>,
}

impl SynoGuardApp {
    fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        let mut error = None;
        let config = match Config::load(Path::new(CONFIG_FILE)) {
            Ok(config) => config,
            Err(err) if Path::new(CONFIG_FILE).exists() => {
                error = Some(format!("Не удалось прочитать конфигурацию: {err}"));
                Config::default()
            }
            Err(_) => Config::default(),
        };
        let config_tx = start_monitor(config.clone(), tx);
        Self {
            interval_input: config.interval_seconds.to_string(),
            timeout_input: config.timeout_seconds.to_string(),
            config,
            status: HashMap::new(),
            events: VecDeque::new(),
            rx,
            config_tx,
            page: Page::Dashboard,
            name_input: String::new(),
            address_input: String::new(),
            editing: None,
            filter_input: String::new(),
            error,
        }
    }

    fn persist(&mut self) {
        match self.config.save(Path::new(CONFIG_FILE)) {
            Ok(()) => {
                let _ = self.config_tx.send(self.config.clone());
                self.error = None;
            }
            Err(err) => self.error = Some(err),
        }
    }

    fn push_event(&mut self, event: LogEntry) {
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(LOG_FILE) {
            let _ = writeln!(
                file,
                "{} [{}] {} ({}): {}",
                event.timestamp, event.level, event.server, event.address, event.message
            );
        }
        self.events.push_front(event);
        while self.events.len() > MAX_EVENTS {
            self.events.pop_back();
        }
    }

    fn receive_updates(&mut self) {
        while let Ok(message) = self.rx.try_recv() {
            match message {
                MonitorMessage::Status(view) => {
                    self.status.insert(view.address.clone(), view);
                }
                MonitorMessage::Event(event) => self.push_event(event),
            }
        }
    }

    fn add_or_update_server(&mut self) {
        let node = Node {
            name: self.name_input.trim().to_string(),
            address: self.address_input.trim().to_string(),
        };
        let mut candidate = self.config.clone();
        if let Some(index) = self.editing {
            if index < candidate.nodes.len() {
                candidate.nodes[index] = node;
            }
        } else {
            candidate.nodes.push(node);
        }
        match candidate.validate() {
            Ok(()) => {
                self.config = candidate;
                self.persist();
                self.name_input.clear();
                self.address_input.clear();
                self.editing = None;
            }
            Err(err) => self.error = Some(err),
        }
    }
}

impl eframe::App for SynoGuardApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.receive_updates();
        ctx.request_repaint_after(Duration::from_millis(500));

        egui::TopBottomPanel::top("header").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading(
                    egui::RichText::new("SYNOGUARD")
                        .color(egui::Color32::from_rgb(0, 230, 118))
                        .strong(),
                );
                ui.label(
                    egui::RichText::new("TOTAL BLACK  /  NAS MONITOR")
                        .color(egui::Color32::GRAY)
                        .small(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        egui::RichText::new(format!("{} NODE(S)", self.config.nodes.len()))
                            .monospace()
                            .color(egui::Color32::LIGHT_GRAY),
                    );
                });
            });
            ui.separator();
            ui.horizontal(|ui| {
                for (label, page) in [
                    ("OVERVIEW", Page::Dashboard),
                    ("SERVERS", Page::Servers),
                    ("EVENT LOG", Page::Events),
                ] {
                    if ui.selectable_label(self.page == page, label).clicked() {
                        self.page = page;
                    }
                }
            });
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(8.0);
            if let Some(err) = self.error.clone() {
                ui.colored_label(egui::Color32::from_rgb(255, 90, 90), err);
                ui.add_space(6.0);
            }
            match self.page {
                Page::Dashboard => self.dashboard(ui),
                Page::Servers => self.servers(ui),
                Page::Events => self.event_log(ui),
            }
        });
    }
}

impl SynoGuardApp {
    fn dashboard(&mut self, ui: &mut egui::Ui) {
        ui.heading("Infrastructure");
        ui.label(
            egui::RichText::new("Live availability of your Synology devices")
                .color(egui::Color32::GRAY),
        );
        ui.add_space(12.0);
        if self.config.nodes.is_empty() {
            ui.group(|ui| {
                ui.label("Серверы ещё не добавлены.");
                if ui.button("Добавить первый сервер").clicked() {
                    self.page = Page::Servers;
                }
            });
        }
        egui::Grid::new("node_grid")
            .num_columns(2)
            .spacing([12.0, 12.0])
            .show(ui, |ui| {
                for node in &self.config.nodes {
                    let state = self.status.get(&node.address);
                    let online = state.map(|s| s.online).unwrap_or(false);
                    egui::Frame::group(ui.style())
                        .fill(egui::Color32::from_rgb(10, 10, 10))
                        .show(ui, |ui| {
                            ui.set_min_width(300.0);
                            ui.horizontal(|ui| {
                                let color = if online {
                                    egui::Color32::from_rgb(0, 230, 118)
                                } else {
                                    egui::Color32::from_rgb(255, 75, 75)
                                };
                                ui.label(egui::RichText::new("●").color(color).size(18.0));
                                ui.heading(&node.name);
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.label(
                                            egui::RichText::new(if online {
                                                "ONLINE"
                                            } else if state.is_some() {
                                                "OFFLINE"
                                            } else {
                                                "WAITING"
                                            })
                                            .color(color)
                                            .strong(),
                                        );
                                    },
                                );
                            });
                            ui.label(
                                egui::RichText::new(&node.address)
                                    .monospace()
                                    .color(egui::Color32::GRAY),
                            );
                            ui.separator();
                            ui.horizontal(|ui| {
                                ui.label(format!(
                                    "Latency: {}",
                                    state
                                        .and_then(|s| s.latency_ms)
                                        .map(|v| format!("{v} ms"))
                                        .unwrap_or_else(|| "—".into())
                                ));
                                ui.separator();
                                ui.label(format!(
                                    "Last check: {}",
                                    state.map(|s| s.checked_at.as_str()).unwrap_or("—")
                                ));
                            });
                        });
                    ui.end_row();
                }
            });
    }

    fn servers(&mut self, ui: &mut egui::Ui) {
        ui.heading("Manage servers");
        ui.label(
            egui::RichText::new("Добавляй устройства по IP-адресу или имени в локальной сети.")
                .color(egui::Color32::GRAY),
        );
        ui.add_space(10.0);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.label(if self.editing.is_some() {
                "EDIT SERVER"
            } else {
                "ADD SERVER"
            });
            ui.horizontal(|ui| {
                ui.label("Name");
                ui.add(
                    egui::TextEdit::singleline(&mut self.name_input)
                        .hint_text("Primary NAS")
                        .desired_width(180.0),
                );
                ui.label("Address");
                ui.add(
                    egui::TextEdit::singleline(&mut self.address_input)
                        .hint_text("192.168.1.100")
                        .desired_width(200.0),
                );
                if ui
                    .button(if self.editing.is_some() {
                        "Save changes"
                    } else {
                        "Add server"
                    })
                    .clicked()
                {
                    self.add_or_update_server();
                }
                if self.editing.is_some() && ui.button("Cancel").clicked() {
                    self.editing = None;
                    self.name_input.clear();
                    self.address_input.clear();
                }
            });
            ui.separator();
            ui.horizontal(|ui| {
                ui.label("Check interval (sec)");
                ui.add(egui::TextEdit::singleline(&mut self.interval_input).desired_width(55.0));
                ui.label("Timeout (sec)");
                ui.add(egui::TextEdit::singleline(&mut self.timeout_input).desired_width(55.0));
                if ui.button("Apply settings").clicked() {
                    match (
                        self.interval_input.parse::<u64>(),
                        self.timeout_input.parse::<u64>(),
                    ) {
                        (Ok(interval), Ok(timeout)) if interval > 0 && timeout > 0 => {
                            self.config.interval_seconds = interval;
                            self.config.timeout_seconds = timeout;
                            self.persist();
                        }
                        _ => {
                            self.error = Some(
                                "Интервал и таймаут должны быть целыми числами больше нуля.".into(),
                            )
                        }
                    }
                }
            });
        });
        ui.add_space(10.0);
        let nodes = self.config.nodes.clone();
        for (index, node) in nodes.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new(&node.name).strong());
                ui.label(
                    egui::RichText::new(&node.address)
                        .monospace()
                        .color(egui::Color32::GRAY),
                );
                if ui.button("Edit").clicked() {
                    self.editing = Some(index);
                    self.name_input = node.name.clone();
                    self.address_input = node.address.clone();
                }
                if ui.button("Remove").clicked() {
                    self.config.nodes.remove(index);
                    self.status.remove(&node.address);
                    self.persist();
                    if self.editing == Some(index) {
                        self.editing = None;
                        self.name_input.clear();
                        self.address_input.clear();
                    }
                }
            });
            ui.separator();
        }
    }

    fn event_log(&mut self, ui: &mut egui::Ui) {
        ui.heading("Event log");
        ui.horizontal(|ui| {
            ui.label("Filter");
            ui.add(
                egui::TextEdit::singleline(&mut self.filter_input)
                    .hint_text("server, address or message")
                    .desired_width(260.0),
            );
            if ui.button("Clear visible history").clicked() {
                self.events.clear();
            }
            ui.label(
                egui::RichText::new(format!("{} recent events", self.events.len()))
                    .color(egui::Color32::GRAY),
            );
        });
        ui.separator();
        egui::ScrollArea::vertical().show(ui, |ui| {
            for event in &self.events {
                let haystack = format!(
                    "{} {} {} {}",
                    event.server, event.address, event.message, event.level
                )
                .to_lowercase();
                if !haystack.contains(&self.filter_input.to_lowercase()) {
                    continue;
                }
                let color = match event.level.as_str() {
                    "ERROR" => egui::Color32::from_rgb(255, 90, 90),
                    "WARN" => egui::Color32::from_rgb(255, 190, 60),
                    _ => egui::Color32::from_rgb(0, 210, 130),
                };
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(&event.timestamp)
                            .monospace()
                            .color(egui::Color32::GRAY),
                    );
                    ui.label(egui::RichText::new(&event.level).strong().color(color));
                    ui.label(egui::RichText::new(&event.server).strong());
                    ui.label(
                        egui::RichText::new(&event.address)
                            .monospace()
                            .color(egui::Color32::GRAY),
                    );
                    ui.label(&event.message);
                });
                ui.separator();
            }
        });
        ui.label(
            egui::RichText::new(format!("Полный журнал сохраняется в {LOG_FILE}"))
                .small()
                .color(egui::Color32::GRAY),
        );
    }
}

fn main() -> eframe::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter("synoguard=info")
        .with_target(false)
        .init();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1120.0, 760.0])
            .with_min_inner_size([850.0, 600.0]),
        ..Default::default()
    };
    eframe::run_native(
        "SynoGuard 2.0",
        options,
        Box::new(|_cc| Ok(Box::new(SynoGuardApp::new()))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_configuration() {
        let config = Config {
            interval_seconds: 5,
            timeout_seconds: 2,
            nodes: vec![Node {
                name: "NAS".into(),
                address: "192.168.1.10".into(),
            }],
        };
        assert!(config.validate().is_ok());
    }

    #[test]
    fn allows_empty_server_list_for_first_launch() {
        assert!(Config::default().validate().is_ok());
    }

    #[test]
    fn rejects_zero_interval() {
        let mut config = Config::default();
        config.interval_seconds = 0;
        assert!(config.validate().unwrap_err().contains("Интервал"));
    }

    #[test]
    fn accepts_local_hostnames() {
        assert!(valid_address("nas.local"));
        assert!(valid_address("storage-01"));
    }

    #[test]
    fn rejects_invalid_addresses() {
        assert!(!valid_address("bad address"));
        assert!(!valid_address("https://nas.local"));
        assert!(!valid_address("-nas.local"));
    }

    #[test]
    fn rejects_duplicate_addresses() {
        let config = Config {
            interval_seconds: 5,
            timeout_seconds: 2,
            nodes: vec![
                Node {
                    name: "NAS".into(),
                    address: "192.168.1.10".into(),
                },
                Node {
                    name: "Backup".into(),
                    address: "192.168.1.10".into(),
                },
            ],
        };
        assert!(config.validate().unwrap_err().contains("уже добавлен"));
    }
}

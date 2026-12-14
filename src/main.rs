mod bsl;
mod dsm;
mod deco;
mod discovery;
mod identity;
mod transfer;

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
    #[serde(default = "default_dark_theme")]
    dark_theme: bool,
    #[serde(default)]
    transfer_monitor: transfer::Settings,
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

fn default_dark_theme() -> bool {
    true
}

impl Default for Config {
    fn default() -> Self {
        Self {
            interval_seconds: default_interval(),
            timeout_seconds: default_timeout(),
            nodes: Vec::new(),
            dark_theme: true,
            transfer_monitor: transfer::Settings::default(),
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
        if self.transfer_monitor.enabled && self.transfer_monitor.port == 0 {
            return Err("TCP-порт журнала передач должен быть от 1 до 65535.".into());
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
        for location in &self.transfer_monitor.device_locations {
            if location.floor.trim().is_empty() {
                return Err("Для сетевой привязки необходимо указать этаж.".into());
            }
            let has_mac = location.mac_address.as_deref().is_some_and(|value| {
                let normalized = normalize_mac(value);
                normalized.len() == 12 && normalized.chars().all(|character| character.is_ascii_hexdigit())
            });
            let has_ip = location.ip_address.as_deref().is_some_and(|value| {
                value.trim().parse::<IpAddr>().is_ok()
            });
            let has_hostname = location.hostname.as_deref().is_some_and(|value| !value.trim().is_empty());
            if !has_mac && !has_ip && !has_hostname {
                return Err("У сетевой привязки должен быть корректный MAC, IP или hostname.".into());
            }
        }

        let deco_settings = &self.transfer_monitor.deco;
        if !deco_settings.host.trim().is_empty() {
            deco::validate_private_host(&deco_settings.host)?;
            if deco_settings.account_email.trim().is_empty() {
                return Err("Укажите TP-Link account email для подключения к Deco.".into());
            }
            if deco_settings.poll_interval_seconds < 30 {
                return Err("Интервал опроса Deco должен быть не меньше 30 секунд.".into());
            }
        } else if !deco_settings.account_email.trim().is_empty() {
            return Err("Укажите локальный IP главного Deco.".into());
        }

        for location in &deco_settings.node_locations {
            if location.node_name.trim().is_empty() || location.floor.trim().is_empty() {
                return Err("Для каждого узла Deco укажите имя и этаж.".into());
            }
            let valid_mac = location.mac_address.as_deref().is_some_and(|value| normalize_mac(value).len() == 17);
            let has_device_id = location.device_id.as_deref().is_some_and(|value| !value.trim().is_empty());
            if !valid_mac && !has_device_id {
                return Err("Привязке этажа Deco нужен MAC узла или его device_id.".into());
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

fn normalize_mac(value: &str) -> String {
    value
        .chars()
        .filter(|character| character.is_ascii_hexdigit())
        .map(|character| character.to_ascii_lowercase())
        .collect()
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SmartHealth {
    Healthy,
    Warning,
    Critical,
    Unsupported,
    Unknown,
}

impl SmartHealth {
    fn label(self) -> &'static str {
        match self {
            Self::Healthy => "В норме",
            Self::Warning => "Внимание",
            Self::Critical => "Критично",
            Self::Unsupported => "Не поддерживается",
            Self::Unknown => "Нет данных",
        }
    }

    fn color(self) -> egui::Color32 {
        match self {
            Self::Healthy => egui::Color32::from_rgb(46, 160, 95),
            Self::Warning => egui::Color32::from_rgb(210, 145, 35),
            Self::Critical => egui::Color32::from_rgb(210, 65, 65),
            Self::Unsupported | Self::Unknown => egui::Color32::GRAY,
        }
    }
}

#[derive(Debug, Clone)]
struct DsmDiskView {
    model: String,
    device: Option<String>,
    capacity: Option<String>,
    temperature: Option<String>,
    power_on_hours: Option<PowerOnTime>,
    power_on_hours_raw: Option<String>,
    power_on_hours_note: Option<String>,
    smart_health: SmartHealth,
    smart_error: Option<String>,
    attributes: Vec<dsm::SmartAttribute>,
}

fn find_string_field(value: &serde_json::Value, keys: &[&str]) -> Option<String> {
    match value {
        serde_json::Value::Object(map) => {
            for key in keys {
                if let Some(value) = map.get(*key).and_then(serde_json::Value::as_str) {
                    if !value.trim().is_empty() {
                        return Some(value.to_string());
                    }
                }
            }
            map.values()
                .find_map(|child| find_string_field(child, keys))
        }
        serde_json::Value::Array(items) => items
            .iter()
            .find_map(|child| find_string_field(child, keys)),
        _ => None,
    }
}

fn is_known_disk_identifier(name: &str) -> bool {
    let digits = |value: &str| !value.is_empty() && value.chars().all(|c| c.is_ascii_digit());

    if let Some(suffix) = name.strip_prefix("sata") {
        return digits(suffix);
    }
    if let Some(suffix) = name.strip_prefix("sd") {
        let letters = suffix
            .chars()
            .take_while(|c| c.is_ascii_alphabetic())
            .count();
        return letters > 0 && suffix.chars().skip(letters).all(|c| c.is_ascii_digit());
    }
    if let Some(suffix) = name.strip_prefix("nvme") {
        if let Some((controller, namespace)) = suffix.split_once('n') {
            let namespace = namespace.strip_suffix('p').unwrap_or(namespace);
            return digits(controller) && digits(namespace);
        }
        return false;
    }
    if let Some(suffix) = name.strip_prefix("mmcblk") {
        return digits(suffix);
    }

    false
}

fn normalize_device_path(value: &str) -> Option<String> {
    let candidate = value.trim();
    let device_name = candidate.strip_prefix("/dev/").unwrap_or(candidate);

    if device_name.is_empty()
        || device_name == "."
        || device_name == ".."
        || device_name.contains("..")
        || !device_name.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.')
        })
    {
        return None;
    }

    if !candidate.starts_with("/dev/") && !is_known_disk_identifier(device_name) {
        return None;
    }

    Some(format!("/dev/{device_name}"))
}

// DSM возвращает отдельную запись для каждого накопителя. Берём путь только
// из полей этой записи, не ищем первый /dev/... в произвольном вложенном JSON.
fn disk_device_path(value: &serde_json::Value) -> Option<String> {
    let fields = value.as_object()?;

    for key in ["device", "dev", "device_path", "disk_path"] {
        if let Some(path) = fields
            .get(key)
            .and_then(serde_json::Value::as_str)
            .and_then(normalize_device_path)
        {
            return Some(path);
        }
    }

    // В некоторых ответах DSM есть только id (например, sata1).
    fields
        .get("id")
        .and_then(serde_json::Value::as_str)
        .and_then(normalize_device_path)
}

fn disk_model(value: &serde_json::Value, device: Option<&str>) -> String {
    let fallback = device
        .map(|path| format!("Накопитель {}", path.rsplit('/').next().unwrap_or(path)))
        .unwrap_or_else(|| "Накопитель без имени".into());

    find_string_field(
        value,
        &[
            "model",
            "model_name",
            "disk_model",
            "display_name",
            "product",
        ],
    )
    .filter(|model| !model.starts_with("/dev/") && Some(model.as_str()) != device)
    .unwrap_or(fallback)
}

enum DsmMessage {
    Finished(Result<Vec<DsmDiskView>, String>),
}

fn find_scalar_field(value: &serde_json::Value, keys: &[&str]) -> Option<String> {
    match value {
        serde_json::Value::Object(map) => {
            for key in keys {
                match map.get(*key) {
                    Some(serde_json::Value::String(text)) if !text.trim().is_empty() => {
                        return Some(text.trim().to_string());
                    }
                    Some(serde_json::Value::Number(number)) => return Some(number.to_string()),
                    _ => {}
                }
            }
            map.values()
                .find_map(|child| find_scalar_field(child, keys))
        }
        serde_json::Value::Array(items) => items
            .iter()
            .find_map(|child| find_scalar_field(child, keys)),
        _ => None,
    }
}

fn friendly_disk_name(model: &str) -> String {
    let upper = model.to_ascii_uppercase();
    if upper.starts_with("WD") {
        format!("Western Digital {model}")
    } else if upper.starts_with("ST") {
        format!("Seagate {model}")
    } else {
        model.to_string()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PowerOnTime {
    total_millis: u64,
}

fn parse_power_on_time(raw: &str) -> Option<PowerOnTime> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }

    // Часть DSM/ATA-устройств возвращает только количество часов.
    if let Ok(hours) = raw.parse::<u64>() {
        return Some(PowerOnTime {
            total_millis: hours.checked_mul(3_600_000)?,
        });
    }

    // Поддерживаем варианты DSM/SMART: 6612h+29m+41.521s,
    // 6612 h 29 min 41.521 sec, 6612 hours и 396720 minutes.
    let normalized = raw
        .to_ascii_lowercase()
        .replace("hours", "h")
        .replace("hour", "h")
        .replace("hrs", "h")
        .replace("hr", "h")
        .replace("minutes", "m")
        .replace("minute", "m")
        .replace("mins", "m")
        .replace("min", "m")
        .replace("seconds", "s")
        .replace("second", "s")
        .replace("secs", "s")
        .replace("sec", "s")
        .replace("days", "d")
        .replace("day", "d");

    let mut total_millis = 0.0_f64;
    let mut number = String::new();
    let mut found_component = false;

    for character in normalized.chars() {
        if character.is_ascii_digit() || character == '.' {
            number.push(character);
            continue;
        }

        if character.is_ascii_whitespace() || character == '+' || character == ',' {
            continue;
        }

        let multiplier = match character {
            'd' => 86_400_000.0,
            'h' => 3_600_000.0,
            'm' => 60_000.0,
            's' => 1_000.0,
            _ => return None,
        };

        let value = number.parse::<f64>().ok()?;
        if !value.is_finite() || value < 0.0 {
            return None;
        }
        total_millis += value * multiplier;
        number.clear();
        found_component = true;
    }

    if !number.is_empty()
        || !found_component
        || !total_millis.is_finite()
        || total_millis > u64::MAX as f64
    {
        return None;
    }

    Some(PowerOnTime {
        total_millis: total_millis.round() as u64,
    })
}

fn format_power_on_duration(time: PowerOnTime) -> String {
    let hours = time.total_millis / 3_600_000;
    let minutes = (time.total_millis % 3_600_000) / 60_000;
    let seconds_millis = (time.total_millis % 60_000) as u32;
    let seconds = seconds_millis / 1_000;
    let millis = seconds_millis % 1_000;

    if minutes == 0 && seconds == 0 && millis == 0 {
        format!("{hours} ч")
    } else if millis == 0 && seconds == 0 {
        format!("{hours} ч {minutes} мин")
    } else if millis == 0 {
        format!("{hours} ч {minutes} мин {seconds} с")
    } else {
        format!("{hours} ч {minutes} мин {seconds},{millis:03} с")
    }
}

fn format_power_on_time(time: PowerOnTime) -> String {
    let total_months = (time.total_millis as f64 / 1_000.0 / 86_400.0 / 30.436875).floor() as u64;
    let years = total_months / 12;
    let months = total_months % 12;
    match (years, months) {
        (0, 0) => "менее месяца".into(),
        (0, 1) => "около 1 месяца".into(),
        (0, n) => format!("около {n} мес."),
        (1, 0) => "около 1 года".into(),
        (1, n) => format!("около 1 года {n} мес."),
        (n, 0) => format!("около {n} лет"),
        (n, m) => format!("около {n} лет {m} мес."),
    }
}

fn evaluate_smart_health(
    disk_info: &serde_json::Value,
    attributes: &[dsm::SmartAttribute],
) -> SmartHealth {
    // Non-zero pending or uncorrectable sectors are serious warning signs.
    for name in ["Current_Pending_Sector", "Offline_Uncorrectable"] {
        if attributes
            .iter()
            .find(|attribute| attribute.name.eq_ignore_ascii_case(name))
            .and_then(|attribute| attribute.raw.parse::<u64>().ok())
            .is_some_and(|value| value > 0)
        {
            return SmartHealth::Critical;
        }
    }

    // Reallocated sectors are worth flagging, even when the drive is still online.
    if attributes
        .iter()
        .find(|attribute| attribute.name.eq_ignore_ascii_case("Reallocated_Sector_Ct"))
        .and_then(|attribute| attribute.raw.parse::<u64>().ok())
        .is_some_and(|value| value > 0)
    {
        return SmartHealth::Warning;
    }

    // A normalized SMART value at or below its threshold is a failure condition.
    for attribute in attributes {
        let current = attribute.current.parse::<u64>().ok();
        let threshold = attribute.threshold.parse::<u64>().ok();
        if matches!((current, threshold), (Some(value), Some(limit)) if limit > 0 && value <= limit)
        {
            return SmartHealth::Critical;
        }
        if !attribute.status.trim().is_empty()
            && !attribute.status.eq_ignore_ascii_case("OK")
            && !attribute.status.eq_ignore_ascii_case("normal")
        {
            return SmartHealth::Warning;
        }
    }

    if let Some(status) = find_string_field(disk_info, &["smart_status"]) {
        match status.trim().to_ascii_lowercase().as_str() {
            "normal" | "healthy" | "ok" => return SmartHealth::Healthy,
            "warning" | "warn" => return SmartHealth::Warning,
            "critical" | "failed" | "failure" | "abnormal" | "bad" => {
                return SmartHealth::Critical;
            }
            "unsupported" | "not_supported" | "not support" => {
                return SmartHealth::Unsupported;
            }
            _ => {}
        }
    }

    if attributes.is_empty() {
        SmartHealth::Unknown
    } else if attributes.iter().all(|attribute| {
        attribute.status.is_empty()
            || attribute.status.eq_ignore_ascii_case("OK")
            || attribute.status.eq_ignore_ascii_case("normal")
    }) {
        SmartHealth::Healthy
    } else {
        SmartHealth::Warning
    }
}

fn read_power_on_hours(
    attributes: &[dsm::SmartAttribute],
) -> (Option<PowerOnTime>, Option<String>, Option<String>) {
    let Some(attribute) = attributes
        .iter()
        .find(|attribute| {
            let normalized = attribute
                .name
                .to_ascii_lowercase()
                .replace('_', "")
                .replace('-', "")
                .replace(' ', "");
            matches!(
                normalized.as_str(),
                "poweronhours"
                    | "poweronhoursandmilliseconds"
                    | "accumulatedpowerontime"
                    | "accumulatedpoweronhours"
                    | "powerontime"
            )
        })
        .or_else(|| {
            attributes.iter().find(|attribute| {
                attribute.id.trim() == "9"
                    && attribute.name.to_ascii_lowercase().contains("power")
                    && attribute.name.to_ascii_lowercase().contains("on")
            })
        })
    else {
        return (
            None,
            None,
            Some("В ответе этого диска нет атрибута Power_On_Hours.".into()),
        );
    };

    let raw = attribute.raw.trim().to_string();
    match parse_power_on_time(&raw) {
        Some(time) => (Some(time), Some(raw), None),
        None => (
            None,
            Some(raw.clone()),
            Some(format!("Не удалось разобрать Power_On_Hours: {raw}")),
        ),
    }
}

fn collect_dsm(config: dsm::DsmConfig) -> Result<Vec<DsmDiskView>, String> {
    let client = dsm::DsmClient::connect(&config)?;
    let storage = client.load_storage_info()?;
    let disks = storage
        .get("disks")
        .or_else(|| storage.get("data").and_then(|value| value.get("disks")))
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "DSM не вернула список дисков в load_info.".to_string())?;

    // Сначала строим карту путей по записям DSM. Повторяющийся путь считаем
    // неоднозначным и не приписываем SMART ни одной из таких записей.
    let device_paths: Vec<Option<String>> = disks.iter().map(disk_device_path).collect();
    let mut device_counts: HashMap<String, usize> = HashMap::new();
    for device in device_paths.iter().flatten() {
        *device_counts.entry(device.clone()).or_default() += 1;
    }

    let mut result = Vec::with_capacity(disks.len());
    for (disk_info, device) in disks.iter().zip(device_paths) {
        let model = friendly_disk_name(&disk_model(disk_info, device.as_deref()));
        let capacity = find_scalar_field(
            disk_info,
            &[
                "capacity",
                "size",
                "disk_size",
                "size_total",
                "total_size",
                "disk_size_bytes",
            ],
        );

        // Запрашиваем SMART строго по пути текущей записи. Ошибка одного диска
        // не прерывает сбор данных для остальных накопителей.
        let smart_result = match device.as_deref() {
            None => Err("DSM не указала путь этого накопителя.".to_string()),
            Some(path) if device_counts.get(path).copied().unwrap_or_default() > 1 => Err(format!(
                "DSM вернула повторяющийся путь {path}; нельзя надёжно определить диск."
            )),
            Some(path) => client.get_smart_info(path),
        };

        let (attributes, smart_health, smart_error) = match smart_result {
            Ok(attributes) if attributes.is_empty() => (
                Vec::new(),
                SmartHealth::Unknown,
                Some("DSM вернула пустой список SMART-атрибутов.".into()),
            ),
            Ok(attributes) => {
                let health = evaluate_smart_health(disk_info, &attributes);
                (attributes, health, None)
            }
            Err(error) => (Vec::new(), SmartHealth::Unknown, Some(error)),
        };

        let temperature = attributes
            .iter()
            .find(|attribute| {
                attribute.name.eq_ignore_ascii_case("Temperature_Celsius")
                    || attribute.name.eq_ignore_ascii_case("Temperature")
            })
            .and_then(|attribute| attribute.raw.parse::<i64>().ok())
            .map(|value| value.to_string());
        let (power_on_hours, power_on_hours_raw, power_on_hours_note) =
            read_power_on_hours(&attributes);

        tracing::info!(
            disk = %model,
            device = device.as_deref().unwrap_or("не определён"),
            smart_attributes = attributes.len(),
            power_on_hours_raw = power_on_hours_raw.as_deref().unwrap_or("нет"),
            "SMART-ответ получен для диска"
        );

        result.push(DsmDiskView {
            device,
            model,
            capacity,
            temperature,
            power_on_hours,
            power_on_hours_raw,
            power_on_hours_note,
            smart_health,
            smart_error,
            attributes,
        });
    }

    if result.is_empty() {
        return Err("В ответе DSM не удалось найти ни одного дискового устройства.".into());
    }
    Ok(result)
}

enum MonitorMessage {
    Status(NodeView),
    Event(LogEntry),
    Dsm(DsmMessage),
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
    Transfers,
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
    notice: Option<String>,
    transition_started: Instant,
    dsm_url_input: String,
    dsm_username_input: String,
    dsm_password_input: String,
    dsm_tx: Sender<DsmMessage>,
    dsm_rx: Receiver<DsmMessage>,
    dsm_busy: bool,
    dsm_disks: Vec<DsmDiskView>,
    transfer_tx: Sender<transfer::ListenerConfig>,
    transfer_rx: Receiver<transfer::Message>,
    transfer_events: VecDeque<transfer::TransferEvent>,
    deco_tx: Sender<deco::Message>,
    deco_rx: Receiver<deco::Message>,
    discovery_tx: Sender<Result<Vec<discovery::DiscoveredDevice>, String>>,
    discovery_rx: Receiver<Result<Vec<discovery::DiscoveredDevice>, String>>,
    discovery_busy: bool,
    discovered_devices: Vec<discovery::DiscoveredDevice>,
    discovery_status: String,
    deco_stop_tx: Option<Sender<()>>,
    deco_snapshot: Option<deco::Snapshot>,
    deco_password_input: String,
    deco_status: String,
    deco_node_floor_inputs: HashMap<String, String>,
    deco_node_room_inputs: HashMap<String, String>,
    resolved_identities: HashMap<String, (Instant, identity::IdentityInfo)>,
    transfer_status: String,
    transfer_port_input: String,
    transfer_filter_input: String,
    location_mac_input: String,
    location_ip_input: String,
    location_hostname_input: String,
    location_floor_input: String,
    location_room_input: String,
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
        let (dsm_tx, dsm_rx) = mpsc::channel();
        let transfer_port_input = config.transfer_monitor.port.to_string();
        let transfer_initial = transfer::ListenerConfig {
            settings: config.transfer_monitor.clone(),
            nas_addresses: config.nodes.iter().map(|node| node.address.clone()).collect(),
            deco_snapshot: None,
        };
        let (transfer_message_tx, transfer_rx) = mpsc::channel();
        let (deco_tx, deco_rx) = mpsc::channel();
        let (discovery_tx, discovery_rx) = mpsc::channel();
        let transfer_tx = transfer::start_monitor(transfer_initial, transfer_message_tx);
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
            notice: None,
            transition_started: Instant::now(),
            dsm_url_input: "http://192.168.31.90:5000".into(),
            dsm_username_input: String::new(),
            dsm_password_input: String::new(),
            dsm_tx,
            dsm_rx,
            dsm_busy: false,
            dsm_disks: Vec::new(),
            transfer_tx,
            transfer_rx,
            transfer_events: VecDeque::new(),
            deco_tx,
            deco_rx,
            discovery_tx,
            discovery_rx,
            discovery_busy: false,
            discovered_devices: Vec::new(),
            discovery_status: "Поиск ещё не запускался.".into(),
            deco_stop_tx: None,
            deco_snapshot: None,
            deco_password_input: String::new(),
            deco_status: "Deco не подключён.".into(),
            deco_node_floor_inputs: HashMap::new(),
            deco_node_room_inputs: HashMap::new(),
            resolved_identities: HashMap::new(),
            transfer_status: "Приём журнала передач выключен.".into(),
            transfer_port_input,
            transfer_filter_input: String::new(),
            location_mac_input: String::new(),
            location_ip_input: String::new(),
            location_hostname_input: String::new(),
            location_floor_input: String::new(),
            location_room_input: String::new(),
        }
    }

    fn persist(&mut self) {
        match self.config.save(Path::new(CONFIG_FILE)) {
            Ok(()) => {
                let _ = self.config_tx.send(self.config.clone());
                let _ = self.transfer_tx.send(transfer::ListenerConfig {
                    settings: self.config.transfer_monitor.clone(),
                    nas_addresses: self.config.nodes.iter().map(|node| node.address.clone()).collect(),
                    deco_snapshot: self.deco_snapshot.clone(),
                });
                self.error = None;
            }
            Err(err) => self.error = Some(err),
        }
    }

    fn start_deco_monitor(&mut self) {
        let settings = self.config.transfer_monitor.deco.clone();
        if let Err(error) = deco::validate_private_host(&settings.host) {
            self.error = Some(error);
            return;
        }
        if settings.account_email.trim().is_empty() || self.deco_password_input.is_empty() {
            self.error = Some("Введите TP-Link account email и пароль. Пароль не сохраняется в конфигурации.".into());
            return;
        }
        if settings.poll_interval_seconds < 30 {
            self.error = Some("Интервал опроса Deco должен быть не меньше 30 секунд.".into());
            return;
        }
        if let Err(error) = self.config.validate() {
            self.error = Some(error);
            return;
        }

        self.persist();
        if self.error.is_some() {
            return;
        }
        if let Some(stop_tx) = self.deco_stop_tx.take() {
            let _ = stop_tx.send(());
        }
        let stop_tx = deco::start_monitor(
            settings,
            self.deco_password_input.clone(),
            self.deco_tx.clone(),
        );
        self.deco_stop_tx = Some(stop_tx);
        self.deco_password_input.clear();
        self.deco_status = "Подключаемся к Deco по локальной сети…".into();
        self.notice = Some("Опрос Deco запущен. Пароль оставлен только в памяти рабочего потока.".into());
        self.error = None;
    }

    fn apply_deco_snapshot(&mut self, snapshot: deco::Snapshot) {
        for event in &mut self.transfer_events {
            transfer::apply_deco_snapshot_to_event(
                event,
                &snapshot,
                &self.config.transfer_monitor.device_locations,
                &self.config.transfer_monitor.deco.node_locations,
            );
        }
        self.deco_snapshot = Some(snapshot.clone());
        let _ = self.transfer_tx.send(transfer::ListenerConfig {
            settings: self.config.transfer_monitor.clone(),
            nas_addresses: self.config.nodes.iter().map(|node| node.address.clone()).collect(),
            deco_snapshot: Some(snapshot),
        });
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
        while let Ok(message) = self.dsm_rx.try_recv() {
            match message {
                DsmMessage::Finished(Ok(disks)) => {
                    self.dsm_disks = disks;
                    self.dsm_busy = false;
                    self.error = None;
                    self.notice = Some(format!(
                        "Получены SMART-данные для {} дисков.",
                        self.dsm_disks.len()
                    ));
                }
                DsmMessage::Finished(Err(error)) => {
                    self.dsm_busy = false;
                    self.error = Some(format!("Проверка DSM не выполнена: {error}"));
                    self.notice = None;
                }
            }
        }
        while let Ok(message) = self.deco_rx.try_recv() {
            match message {
                deco::Message::Status(status) => {
                    self.deco_status = status;
                }
                deco::Message::Snapshot(snapshot) => {
                    let online_nodes = snapshot.nodes.iter().filter(|node| node.online).count();
                    let online_clients = snapshot.clients.iter().filter(|client| client.online).count();
                    self.deco_status = format!(
                        "Deco обновлён · узлов в сети: {online_nodes}/{} · клиентов онлайн: {online_clients} · {}",
                        snapshot.nodes.len(),
                        snapshot.captured_at,
                    );
                    self.apply_deco_snapshot(snapshot);
                }
            }
        }
        while let Ok(message) = self.transfer_rx.try_recv() {
            match message {
                transfer::Message::Event(mut event) => {
                    if event.identity_pending {
                        if let Some((resolved_at, identity)) = self.resolved_identities.get(&event.source_ip) {
                            if resolved_at.elapsed() <= Duration::from_secs(5) {
                                transfer::apply_identity(&mut event, identity);
                            }
                        }
                    }
                    self.transfer_events.push_front(event);
                    while self.transfer_events.len() > MAX_EVENTS {
                        self.transfer_events.pop_back();
                    }
                }
                transfer::Message::IdentityResolved { source_ip, identity } => {
                    for event in &mut self.transfer_events {
                        if event.source_ip == source_ip && event.identity_pending {
                            transfer::apply_identity(event, &identity);
                        }
                    }
                    self.resolved_identities.insert(source_ip, (Instant::now(), identity));
                    self.resolved_identities
                        .retain(|_, (resolved_at, _)| resolved_at.elapsed() < Duration::from_secs(5));
                }
                transfer::Message::Status(status) => self.transfer_status = status,
            }
        }
        while let Ok(message) = self.rx.try_recv() {
            match message {
                MonitorMessage::Status(view) => {
                    self.status.insert(view.address.clone(), view);
                }
                MonitorMessage::Event(event) => self.push_event(event),
                MonitorMessage::Dsm(_) => {}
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

impl Drop for SynoGuardApp {
    fn drop(&mut self) {
        if let Some(stop_tx) = self.deco_stop_tx.take() {
            let _ = stop_tx.send(());
        }
    }
}

impl eframe::App for SynoGuardApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        ctx.set_visuals(if self.config.dark_theme {
            let mut visuals = egui::Visuals::dark();
            visuals.panel_fill = egui::Color32::from_rgb(13, 18, 30);
            visuals.window_fill = egui::Color32::from_rgb(20, 27, 43);
            visuals
        } else {
            let mut visuals = egui::Visuals::light();
            visuals.panel_fill = egui::Color32::from_rgb(241, 246, 252);
            visuals.window_fill = egui::Color32::WHITE;
            visuals
        });
        ctx.style_mut(|style| {
            style.spacing.button_padding = egui::vec2(20.0, 14.0);
            style.spacing.item_spacing = egui::vec2(14.0, 14.0);
            style.visuals.window_corner_radius = egui::CornerRadius::same(18);
            style.visuals.widgets.noninteractive.corner_radius = egui::CornerRadius::same(14);
            style.visuals.widgets.inactive.corner_radius = egui::CornerRadius::same(14);
            style.visuals.widgets.hovered.corner_radius = egui::CornerRadius::same(14);
            style.visuals.widgets.active.corner_radius = egui::CornerRadius::same(14);
            style.visuals.widgets.inactive.bg_fill = if self.config.dark_theme {
                egui::Color32::from_rgb(35, 48, 70)
            } else {
                egui::Color32::from_rgb(226, 235, 245)
            };
            style.visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(0, 145, 125);
            style.visuals.widgets.active.bg_fill = egui::Color32::from_rgb(0, 190, 145);
            let foreground = if self.config.dark_theme {
                egui::Color32::from_rgb(225, 238, 250)
            } else {
                egui::Color32::from_rgb(28, 43, 60)
            };
            style.visuals.widgets.inactive.fg_stroke.color = foreground;
            style.visuals.widgets.hovered.fg_stroke.color = egui::Color32::WHITE;
            style.visuals.widgets.active.fg_stroke.color = egui::Color32::WHITE;
        });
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
                    egui::RichText::new("МОНИТОРИНГ NAS")
                        .color(egui::Color32::GRAY)
                        .small(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let theme_label = if self.config.dark_theme {
                        "Светлая тема"
                    } else {
                        "Тёмная тема"
                    };
                    if ui.button(theme_label).clicked() {
                        self.config.dark_theme = !self.config.dark_theme;
                        self.persist();
                    }
                    ui.label(
                        egui::RichText::new(format!("УЗЛОВ: {}", self.config.nodes.len()))
                            .monospace()
                            .color(ui.visuals().weak_text_color()),
                    );
                });
            });
            ui.separator();
            ui.horizontal(|ui| {
                for (label, page) in [
                    ("ОБЗОР", Page::Dashboard),
                    ("СЕРВЕРЫ", Page::Servers),
                    ("ПЕРЕДАЧИ ДАННЫХ", Page::Transfers),
                    ("ЖУРНАЛ СОБЫТИЙ", Page::Events),
                ] {
                    if ui.selectable_label(self.page == page, label).clicked() {
                        if self.page != page {
                            self.page = page;
                            self.transition_started = Instant::now();
                        }
                    }
                }
            });
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let elapsed = self.transition_started.elapsed();
                    let progress = (elapsed.as_secs_f32() / 0.18).clamp(0.0, 1.0);
                    if progress < 1.0 {
                        ctx.request_repaint_after(Duration::from_millis(16));
                    }
                    ui.vertical_centered(|ui| {
                        ui.set_max_width(1180.0);
                        ui.add_space(12.0 + (1.0 - progress) * 10.0);
                        if let Some(err) = self.error.clone() {
                            ui.colored_label(egui::Color32::from_rgb(255, 90, 90), err);
                            ui.add_space(8.0);
                        }
                        if let Some(message) = self.notice.clone() {
                            ui.colored_label(egui::Color32::from_rgb(0, 190, 130), message);
                            ui.add_space(8.0);
                        }
                        match self.page {
                            Page::Dashboard => self.dashboard(ui),
                            Page::Servers => self.servers(ui),
                            Page::Transfers => self.transfers(ui),
                            Page::Events => self.event_log(ui),
                        }
                    });
                });
        });
    }
}

impl SynoGuardApp {
    fn dashboard(&mut self, ui: &mut egui::Ui) {
        ui.heading(egui::RichText::new("Центр мониторинга").size(27.0).strong());
        ui.label(
            egui::RichText::new("Инфраструктура Synology · состояние узлов и доступность")
                .color(egui::Color32::GRAY),
        );
        ui.add_space(10.0);
        egui::Frame::group(ui.style()).inner_margin(egui::Margin::same(14)).show(ui, |ui| {
            ui.label(egui::RichText::new("МОНИТОРИНГ SYNLOGY").strong());
            ui.horizontal(|ui| {
                ui.label("DSM");
                ui.add(egui::TextEdit::singleline(&mut self.dsm_url_input).desired_width(230.0).hint_text("http://192.168.1.10:5000"));
                ui.label("Пользователь");
                ui.add(egui::TextEdit::singleline(&mut self.dsm_username_input).desired_width(130.0));
                ui.label("Пароль");
                ui.add(egui::TextEdit::singleline(&mut self.dsm_password_input).password(true).desired_width(130.0));
                let button = egui::Button::new(if self.dsm_busy { "Проверяем…" } else { "Проверить NAS" });
                if ui.add_enabled(!self.dsm_busy, button).clicked() {
                    let mut config = dsm::DsmConfig::new(
                        self.dsm_url_input.trim(),
                        self.dsm_username_input.trim(),
                        self.dsm_password_input.as_str()
                    );
                    config.timeout = Duration::from_secs(20);
                    let tx = self.dsm_tx.clone();
                    self.dsm_busy = true;
                    self.error = None;
                    self.notice = Some("Подключаемся к DSM и читаем SMART…".into());
                    thread::spawn(move || {
                        let result = collect_dsm(config);
                        let _ = tx.send(DsmMessage::Finished(result));
                    });
                }
            });
            ui.label(egui::RichText::new("Пароль используется только для подключения и не сохраняется в конфигурации.").small().color(egui::Color32::GRAY));
        });
        if !self.dsm_disks.is_empty() {
            ui.add_space(8.0);
            ui.heading("Диски и SMART");
            egui::Grid::new("dsm_smart_grid")
                .striped(true)
                .show(ui, |ui| {
                    ui.strong("Модель диска");
                    ui.strong("SMART");
                    ui.strong("Температура");
                    ui.strong("Наработка");
                    ui.strong("Переназначенные");
                    ui.strong("Ожидающие");
                    ui.end_row();
                    for disk in &self.dsm_disks {
                        let raw = |name: &str| {
                            disk.attributes
                                .iter()
                                .find(|a| a.name.eq_ignore_ascii_case(name))
                                .map(|a| a.raw.as_str())
                                .unwrap_or("—")
                        };
                        ui.label(egui::RichText::new(&disk.model).strong());
                        ui.label(
                            egui::RichText::new(disk.smart_health.label())
                                .strong()
                                .color(disk.smart_health.color()),
                        );
                        ui.label(
                            disk.temperature
                                .as_deref()
                                .map(|v| format!("{v} °C"))
                                .unwrap_or_else(|| "—".into()),
                        );
                        ui.vertical(|ui| {
                            if let Some(time) = disk.power_on_hours {
                                ui.label(format_power_on_duration(time));
                                ui.label(
                                    egui::RichText::new(format_power_on_time(time))
                                        .small()
                                        .color(egui::Color32::GRAY),
                                );
                            } else {
                                ui.label("Нет данных");
                            }
                        });
                        ui.label(raw("Reallocated_Sector_Ct"));
                        ui.label(raw("Current_Pending_Sector"));
                        ui.end_row();
                        ui.vertical(|ui| {
                            if let Some(device) = disk.device.as_deref() {
                                ui.label(
                                    egui::RichText::new(device)
                                        .small()
                                        .monospace()
                                        .color(egui::Color32::GRAY),
                                );
                            } else {
                                ui.label(
                                    egui::RichText::new("Путь устройства не определён")
                                        .small()
                                        .color(egui::Color32::GRAY),
                                );
                            }
                            ui.label(
                                egui::RichText::new(format!(
                                    "SMART-атрибутов получено: {}",
                                    disk.attributes.len()
                                ))
                                .small()
                                .color(egui::Color32::GRAY),
                            );
                            if let Some(error) = disk.smart_error.as_deref() {
                                ui.label(
                                    egui::RichText::new(error)
                                        .small()
                                        .color(egui::Color32::from_rgb(210, 145, 35)),
                                );
                            }
                            if let Some(note) = disk.power_on_hours_note.as_deref() {
                                ui.label(
                                    egui::RichText::new(note)
                                        .small()
                                        .color(egui::Color32::from_rgb(210, 145, 35)),
                                );
                            }
                            ui.collapsing(
                                format!("Показать SMART ({})", disk.attributes.len()),
                                |ui| {
                                    if disk.attributes.is_empty() {
                                        ui.label("DSM не вернула SMART-атрибуты.");
                                    }
                                    for attribute in &disk.attributes {
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(
                                                egui::RichText::new(format!(
                                                    "{} · {}",
                                                    attribute.id, attribute.name
                                                ))
                                                .strong(),
                                            );
                                            ui.label(format!("RAW: {}", attribute.raw));
                                            ui.label(format!(
                                                "Current/Worst/Threshold: {}/{}/{}",
                                                attribute.current,
                                                attribute.worst,
                                                attribute.threshold
                                            ));
                                            ui.label(&attribute.status);
                                        });
                                    }
                                },
                            );
                        });
                        ui.end_row();
                    }
                });
        }
        ui.add_space(14.0);
        let online_count = self
            .config
            .nodes
            .iter()
            .filter(|node| {
                self.status
                    .get(&node.address)
                    .map(|s| s.online)
                    .unwrap_or(false)
            })
            .count();
        let offline_count = self
            .config
            .nodes
            .iter()
            .filter(|node| {
                self.status
                    .get(&node.address)
                    .map(|s| !s.online)
                    .unwrap_or(false)
            })
            .count();
        ui.horizontal(|ui| {
            for (label, value, color) in [
                (
                    "ВСЕГО УЗЛОВ",
                    self.config.nodes.len().to_string(),
                    egui::Color32::from_rgb(80, 170, 255),
                ),
                (
                    "В СЕТИ",
                    online_count.to_string(),
                    egui::Color32::from_rgb(0, 210, 145),
                ),
                (
                    "НЕДОСТУПНЫ",
                    offline_count.to_string(),
                    egui::Color32::from_rgb(255, 85, 105),
                ),
            ] {
                egui::Frame::group(ui.style())
                    .fill(if self.config.dark_theme {
                        egui::Color32::from_rgb(24, 34, 52)
                    } else {
                        egui::Color32::WHITE
                    })
                    .stroke(egui::Stroke::new(1.0_f32, color))
                    .corner_radius(egui::CornerRadius::same(14))
                    .inner_margin(egui::Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_min_width(205.0);
                        ui.set_min_height(88.0);
                        ui.label(egui::RichText::new(label).size(13.0).color(color).strong());
                        let value_color = if self.config.dark_theme {
                            egui::Color32::from_rgb(245, 249, 255)
                        } else {
                            egui::Color32::from_rgb(28, 43, 60)
                        };
                        ui.label(
                            egui::RichText::new(value)
                                .size(32.0)
                                .strong()
                                .color(value_color),
                        );
                    });
            }
        });
        ui.horizontal(|ui| {
            if ui
                .add_sized(
                    [230.0, 48.0],
                    egui::Button::new(
                        egui::RichText::new("Экспорт для 1С · JSON")
                            .size(15.0)
                            .strong(),
                    ),
                )
                .clicked()
            {
                let nodes: Vec<_> = self
                    .config
                    .nodes
                    .iter()
                    .map(|node| {
                        let state = self.status.get(&node.address);
                        serde_json::json!({
                            "name": node.name,
                            "address": node.address,
                            "availability": match state {
                                Some(value) if value.online => "online",
                                Some(_) => "offline",
                                None => "unknown"
                            },
                            "latency_ms": state.and_then(|value| value.latency_ms),
                            "checked_at": state.map(|value| value.checked_at.as_str())
                        })
                    })
                    .collect();
                let snapshot = serde_json::json!({
                    "application": "SynoGuard",
                    "schema_version": 1,
                    "generated_at": Local::now().to_rfc3339(),
                    "monitoring_scope": "network_reachability_only",
                    "smart_data_available": false,
                    "nodes": nodes
                });
                match serde_json::to_string_pretty(&snapshot)
                    .map_err(|error| error.to_string())
                    .and_then(|json| {
                        fs::write("synoguard-1c.json", json).map_err(|error| error.to_string())
                    }) {
                    Ok(()) => {
                        self.error = None;
                        self.notice = Some(
                            "Снимок сохранён в synoguard-1c.json. Его можно прочитать из 1С."
                                .into(),
                        );
                    }
                    Err(error) => {
                        self.notice = None;
                        self.error = Some(format!("Не удалось экспортировать данные: {error}"));
                    }
                }
            }
            ui.label(
                egui::RichText::new("Формат обмена: JSON · BSL")
                    .small()
                    .color(egui::Color32::from_rgb(90, 160, 210)),
            );
        });
        ui.add_space(8.0);
        if self.config.nodes.is_empty() {
            ui.group(|ui| {
                ui.label("Устройства ещё не добавлены.");
                if ui.button("Добавить первое устройство").clicked() {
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
                        .fill(if self.config.dark_theme {
                            egui::Color32::from_rgb(24, 34, 52)
                        } else {
                            egui::Color32::WHITE
                        })
                        .stroke(egui::Stroke::new(
                            1.0_f32,
                            if online {
                                egui::Color32::from_rgb(0, 205, 145)
                            } else if state.is_some() {
                                egui::Color32::from_rgb(245, 82, 100)
                            } else {
                                egui::Color32::from_rgb(95, 135, 180)
                            },
                        ))
                        .corner_radius(egui::CornerRadius::same(16))
                        .inner_margin(egui::Margin::same(14))
                        .show(ui, |ui| {
                            ui.set_min_width(360.0);
                            ui.set_min_height(132.0);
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
                                                "В СЕТИ"
                                            } else if state.is_some() {
                                                "НЕДОСТУПЕН"
                                            } else {
                                                "ОЖИДАНИЕ"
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
                                    "Задержка: {}",
                                    state
                                        .and_then(|s| s.latency_ms)
                                        .map(|v| format!("{v} ms"))
                                        .unwrap_or_else(|| "—".into())
                                ));
                                ui.separator();
                                ui.label(format!(
                                    "Последняя проверка: {}",
                                    state.map(|s| s.checked_at.as_str()).unwrap_or("—")
                                ));
                            });
                        });
                    ui.end_row();
                }
            });
    }

    fn transfers(&mut self, ui: &mut egui::Ui) {
        while let Ok(result) = self.discovery_rx.try_recv() {
            self.discovery_busy = false;
            match result {
                Ok(devices) => {
                    self.discovery_status = format!("Обнаружено устройств: {}", devices.len());
                    self.discovered_devices = devices;
                    self.notice = Some(self.discovery_status.clone());
                    self.error = None;
                }
                Err(error) => {
                    self.discovery_status = format!("Поиск завершился с ошибкой: {error}");
                    self.error = Some(self.discovery_status.clone());
                }
            }
        }
        ui.heading(egui::RichText::new("Мониторинг передач данных").size(27.0).strong());
        ui.label(
            egui::RichText::new("Журнал файловых операций Synology SMB · источник, пользователь и действия")
                .color(egui::Color32::GRAY),
        );
        ui.add_space(10.0);

        egui::Frame::group(ui.style())
            .inner_margin(egui::Margin::same(14))
            .show(ui, |ui| {
                ui.label(egui::RichText::new("ПРИЁМ ЖУРНАЛА ОТ NAS").strong());
                ui.horizontal(|ui| {
                    ui.checkbox(
                        &mut self.config.transfer_monitor.enabled,
                        "Включить приём",
                    );
                    ui.label("TCP-порт");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.transfer_port_input)
                            .desired_width(80.0),
                    );
                    if ui.button("Применить").clicked() {
                        match self.transfer_port_input.trim().parse::<u16>() {
                            Ok(port) if port > 0 => {
                                self.config.transfer_monitor.port = port;
                                self.persist();
                                self.notice = Some("Настройки приёма журнала сохранены.".into());
                            }
                            _ => {
                                self.error = Some(
                                    "TCP-порт должен быть целым числом от 1 до 65535.".into(),
                                );
                            }
                        }
                    }
                });
                ui.label(
                    egui::RichText::new(&self.transfer_status)
                        .small()
                        .color(egui::Color32::from_rgb(90, 170, 220)),
                );
                ui.separator();
                ui.label("Разрешённые отправители — NAS, добавленные в разделе «Серверы».");
                ui.label(
                    egui::RichText::new(
                        "На NAS включите SMB Transfer Log и настройте Log Center → Log Sending: IP этого компьютера, TCP, указанный порт, формат BSD (RFC 3164).",
                    )
                    .small()
                    .color(egui::Color32::GRAY),
                );
            });

        ui.add_space(10.0);
        egui::Frame::group(ui.style())
            .inner_margin(egui::Margin::same(14))
            .show(ui, |ui| {
                ui.label(egui::RichText::new("TP-LINK DECO · АВТОМАТИЧЕСКОЕ РАСПОЛОЖЕНИЕ").strong());
                ui.label(
                    egui::RichText::new(
                        "Локальный read-only опрос mesh-сети. Пароль используется только в памяти и не записывается в synoguard.json.",
                    )
                    .small()
                    .color(egui::Color32::GRAY),
                );
                ui.horizontal_wrapped(|ui| {
                    ui.label("Главный Deco IP");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.config.transfer_monitor.deco.host)
                            .hint_text("192.168.68.1")
                            .desired_width(145.0),
                    );
                    if ui.small_button("Найти шлюз").clicked() {
                        match deco::discover_default_gateway() {
                            Ok(gateway) => {
                                let address = gateway.to_string();
                                self.config.transfer_monitor.deco.host = address.clone();
                                self.notice = Some(format!(
                                    "Найден шлюз {address}. Это кандидат на адрес главного Deco — проверьте, что Deco работает как основной роутер."
                                ));
                                self.error = None;
                            }
                            Err(error) => self.error = Some(error),
                        }
                    }
                    ui.label("TP-Link account");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.config.transfer_monitor.deco.account_email)
                            .hint_text("email")
                            .desired_width(190.0),
                    );
                });
                ui.label(
                    egui::RichText::new(
                        "Кнопка подставляет системный шлюз по умолчанию. В режиме точки доступа Deco главным шлюзом может быть другой роутер — в этом случае укажите IP Deco вручную.",
                    )
                    .small()
                    .color(egui::Color32::GRAY),
                );
                ui.horizontal_wrapped(|ui| {
                    ui.label("Пароль");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.deco_password_input)
                            .password(true)
                            .desired_width(190.0)
                            .hint_text("не сохраняется"),
                    );
                    ui.label("Опрос, сек.");
                    ui.add(
                        egui::DragValue::new(&mut self.config.transfer_monitor.deco.poll_interval_seconds)
                            .speed(5)
                            .range(30..=3600),
                    );
                    if ui.button(if self.deco_stop_tx.is_some() { "Переподключить Deco" } else { "Подключить Deco" }).clicked() {
                        self.start_deco_monitor();
                    }
                });
                ui.label(
                    egui::RichText::new(&self.deco_status)
                        .small()
                        .color(egui::Color32::from_rgb(90, 170, 220)),
                );
                if self.deco_snapshot.is_none() {
                    ui.label(
                        egui::RichText::new(
                            "Расположение по mesh сейчас недоступно: подключите главный Deco ниже. Обычный поиск сети находит IP/MAC, но без снимка Deco не знает, к какой точке подключён клиент.",
                        )
                        .small()
                        .color(egui::Color32::from_rgb(220, 170, 90)),
                    );
                }
                if let Some(snapshot) = self.deco_snapshot.clone() {
                    ui.separator();
                    ui.label(format!(
                        "Главный Deco: {} · узлов: {} · клиентов в снимке: {}",
                        snapshot.main_deco_ip,
                        snapshot.nodes.len(),
                        snapshot.clients.len(),
                    ));
                    let online_clients = snapshot.clients.iter().filter(|client| client.online).count();
                    let linked_clients = snapshot.clients.iter()
                        .filter(|client| client.online && client.access_host.is_some())
                        .count();
                    let resolved_links = snapshot.clients.iter()
                        .filter(|client| client.online && snapshot.nodes.iter().any(|node| {
                            deco::client_attached_to_node(client, node)
                        }))
                        .count();
                    ui.label(
                        egui::RichText::new(format!(
                            "Топология: онлайн-клиентов {online_clients} · access_host есть у {linked_clients} · сопоставлено с mesh-узлом {resolved_links}.",
                        ))
                        .small()
                        .color(egui::Color32::from_rgb(90, 170, 220)),
                    );
                    ui.label(
                        egui::RichText::new(
                            "Имя mesh-узла берётся из приложения Deco и сразу показывается как зона подключения. Чтобы вместо технического имени видеть комнату, переименуйте узел в Deco; этаж и помещение ниже можно назначить дополнительно.",
                        )
                        .small()
                        .color(egui::Color32::GRAY),
                    );
                    let node_locations = self.config.transfer_monitor.deco.node_locations.clone();
                    for node in snapshot.nodes.iter() {
                        let existing = node_locations.iter().find(|location| {
                            location.mac_address.as_deref().is_some_and(|mac| deco::normalize_mac(mac) == node.mac_address)
                                || location.device_id.as_deref().is_some_and(|id| node.device_id.as_deref() == Some(id))
                        });
                        let default_floor = existing.map(|location| location.floor.clone()).unwrap_or_default();
                        let default_room = existing.and_then(|location| location.room.clone()).unwrap_or_default();
                        let key = node.mac_address.clone();
                        ui.horizontal_wrapped(|ui| {
                            let attached_clients = snapshot.clients.iter()
                                .filter(|client| client.online && deco::client_attached_to_node(client, node))
                                .collect::<Vec<_>>();
                            let client_names = attached_clients.iter()
                                .take(4)
                                .map(|client| {
                                    if client.name.trim().is_empty() {
                                        client.ip_address.clone()
                                    } else {
                                        client.name.clone()
                                    }
                                })
                                .collect::<Vec<_>>()
                                .join(", ");
                            ui.vertical(|ui| {
                                ui.label(egui::RichText::new(&node.name).strong());
                                ui.label(
                                    egui::RichText::new(format!(
                                        "{} · HW {} · FW {} · {} · {}",
                                        node.model,
                                        node.hardware_version,
                                        node.firmware_version,
                                        node.mac_address,
                                        if node.online { "online" } else { "offline" },
                                    ))
                                    .small()
                                    .color(egui::Color32::GRAY),
                                );
                                ui.label(
                                    egui::RichText::new(format!(
                                        "Подключённых клиентов через этот узел: {}",
                                        attached_clients.len()
                                    ))
                                    .small(),
                                );
                                if !client_names.is_empty() {
                                    ui.label(
                                        egui::RichText::new(format!("Устройства: {client_names}"))
                                            .small()
                                            .color(egui::Color32::GRAY),
                                    );
                                }
                            });
                            let floor_input = self.deco_node_floor_inputs.entry(key.clone())
                                .or_insert_with(|| default_floor.clone());
                            ui.label("Этаж");
                            ui.add(
                                egui::TextEdit::singleline(floor_input)
                                    .hint_text("2-й этаж")
                                    .desired_width(105.0),
                            );
                            let room_input = self.deco_node_room_inputs.entry(key.clone())
                                .or_insert_with(|| default_room.clone());
                            ui.label("Помещение");
                            ui.add(
                                egui::TextEdit::singleline(room_input)
                                    .hint_text("Коридор")
                                    .desired_width(120.0),
                            );
                            if ui.small_button("Сохранить место").clicked() {
                                let floor = self.deco_node_floor_inputs.get(&key).cloned().unwrap_or_default();
                                let room = self.deco_node_room_inputs.get(&key).cloned().unwrap_or_default();
                                if floor.trim().is_empty() {
                                    self.error = Some("Укажите этаж для выбранного Deco-узла.".into());
                                } else {
                                    let mapping = deco::DecoNodeLocation {
                                        device_id: node.device_id.clone(),
                                        mac_address: Some(node.mac_address.clone()),
                                        node_name: node.name.clone(),
                                        floor: floor.trim().to_string(),
                                        room: (!room.trim().is_empty()).then(|| room.trim().to_string()),
                                    };
                                    let existing_index = self.config.transfer_monitor.deco.node_locations.iter().position(|location| {
                                        location.mac_address.as_deref().is_some_and(|mac| deco::normalize_mac(mac) == node.mac_address)
                                            || location.device_id.as_deref().is_some_and(|id| node.device_id.as_deref() == Some(id))
                                    });
                                    if let Some(index) = existing_index {
                                        self.config.transfer_monitor.deco.node_locations[index] = mapping;
                                    } else {
                                        self.config.transfer_monitor.deco.node_locations.push(mapping);
                                    }
                                    self.persist();
                                    if let Some(current) = self.deco_snapshot.clone() {
                                        for event in &mut self.transfer_events {
                                            transfer::apply_deco_snapshot_to_event(
                                                event,
                                                &current,
                                                &self.config.transfer_monitor.device_locations,
                                                &self.config.transfer_monitor.deco.node_locations,
                                            );
                                        }
                                    }
                                    self.notice = Some(format!("Этаж узла {} сохранён.", node.name));
                                    self.error = None;
                                }
                            }
                        });
                    }
                }
            });

        ui.add_space(10.0);
        egui::Frame::group(ui.style())
            .inner_margin(egui::Margin::same(14))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("АВТОМАТИЧЕСКОЕ ОБНАРУЖЕНИЕ УСТРОЙСТВ").strong());
                    if ui
                        .add_enabled(!self.discovery_busy, egui::Button::new("Найти устройства в сети"))
                        .clicked()
                    {
                        self.discovery_busy = true;
                        self.discovery_status = "Определяем подсеть и опрашиваем локальные устройства…".into();
                        let sender = self.discovery_tx.clone();
                        let nas_nodes = self.config.nodes.iter()
                            .map(|node| (node.name.clone(), node.address.clone()))
                            .collect::<Vec<_>>();
                        let snapshot = self.deco_snapshot.clone();
                        let device_locations = self.config.transfer_monitor.device_locations.clone();
                        let node_locations = self.config.transfer_monitor.deco.node_locations.clone();
                        thread::spawn(move || {
                            let result = discovery::scan(
                                &nas_nodes,
                                snapshot.as_ref(),
                                &device_locations,
                                &node_locations,
                            );
                            let _ = sender.send(result);
                        });
                    }
                });
                ui.label(
                    egui::RichText::new(
                        "SynoGuard сам определяет активную частную подсеть, ищет соседей по ARP, проверяет имена Windows и объединяет результаты с данными Deco. Сканирование ограничено небольшими локальными подсетями.",
                    )
                    .small()
                    .color(egui::Color32::GRAY),
                );
                ui.label(
                    egui::RichText::new(&self.discovery_status)
                        .small()
                        .color(egui::Color32::from_rgb(90, 170, 220)),
                );
                if let Some(snapshot) = self.deco_snapshot.as_ref() {
                    let mesh_clients = self.discovered_devices.iter()
                        .filter(|device| device.source.contains("TP-Link Deco"))
                        .count();
                    let node_known = self.discovered_devices.iter()
                        .filter(|device| device.deco_node_name.is_some())
                        .count();
                    let place_known = self.discovered_devices.iter()
                        .filter(|device| device.floor.is_some())
                        .count();
                    ui.label(
                        egui::RichText::new(format!(
                            "Результат привязки: найдено через Deco {mesh_clients} · mesh-узел определён у {node_known} · этаж/помещение подписаны у {place_known}. Снимок: {}.",
                            snapshot.captured_at
                        ))
                        .small()
                        .color(egui::Color32::from_rgb(90, 170, 220)),
                    );
                } else {
                    ui.label(
                        egui::RichText::new(
                            "Место пока не определяется: Deco не подключён. Подключите его в блоке ниже, затем повторите поиск.",
                        )
                        .small()
                        .color(egui::Color32::from_rgb(220, 170, 90)),
                    );
                }

                if self.discovered_devices.is_empty() {
                    ui.label("Список пока пуст. Запустите поиск устройств в локальной сети.");
                } else {
                    let devices = self.discovered_devices.clone();
                    ui.separator();
                    egui::ScrollArea::vertical()
                        .max_height(260.0)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            for device in devices {
                                ui.horizontal_wrapped(|ui| {
                                    ui.vertical(|ui| {
                                        ui.label(egui::RichText::new(&device.display_name).strong());
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "{} · {}",
                                                device.ip_address,
                                                device.mac_address.as_deref().unwrap_or("MAC не получен"),
                                            ))
                                            .monospace()
                                            .small(),
                                        );
                                    });
                                    ui.label(
                                        egui::RichText::new(&device.device_type)
                                            .color(egui::Color32::from_rgb(100, 190, 160)),
                                    );
                                    if let Some(location) = &device.location_hint {
                                        ui.label(
                                            egui::RichText::new(format!("Расположение: {location}"))
                                                .strong(),
                                        );
                                    }
                                    if !device.location_status.is_empty() {
                                        ui.label(
                                            egui::RichText::new(&device.location_status)
                                                .small()
                                                .color(egui::Color32::GRAY),
                                        );
                                    }
                                    if let Some(observed_at) = &device.location_observed_at {
                                        ui.label(
                                            egui::RichText::new(format!("Снимок Deco: {observed_at}"))
                                                .small()
                                                .color(egui::Color32::GRAY),
                                        );
                                    }
                                    if ui.small_button("Уточнить место").clicked() {
                                        self.location_mac_input =
                                            device.mac_address.clone().unwrap_or_default();
                                        self.location_hostname_input =
                                            device.hostname.clone().unwrap_or_default();
                                        self.location_ip_input = device.ip_address.clone();
                                        self.location_floor_input =
                                            device.floor.clone().unwrap_or_default();
                                        self.location_room_input =
                                            device.room.clone().unwrap_or_default();
                                        self.notice = Some(format!(
                                            "Данные {} подставлены в форму исключения. Укажите место, если автоматическое расположение не определено.",
                                            device.display_name
                                        ));
                                    }
                                });
                                ui.separator();
                            }
                        });
                }
            });

        ui.add_space(10.0);
        egui::Frame::group(ui.style())
            .inner_margin(egui::Margin::same(14))
            .show(ui, |ui| {
                ui.collapsing("Ручные исключения и привязки", |ui| {
                ui.label(egui::RichText::new("КАРТА КОМПЬЮТЕРОВ И ЭТАЖЕЙ").strong());
                ui.label(
                    egui::RichText::new(
                        "Имя ПК определяем автоматически. Здесь закрепите известный MAC/hostname/IP за этажом и помещением.",
                    )
                    .small()
                    .color(egui::Color32::GRAY),
                );
                ui.horizontal_wrapped(|ui| {
                    ui.label("MAC");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.location_mac_input)
                            .hint_text("00:11:22:33:44:55")
                            .desired_width(150.0),
                    );
                    ui.label("Hostname");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.location_hostname_input)
                            .hint_text("OFFICE-PC")
                            .desired_width(150.0),
                    );
                    ui.label("IP");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.location_ip_input)
                            .hint_text("192.168.1.44")
                            .desired_width(125.0),
                    );
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label("Этаж");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.location_floor_input)
                            .hint_text("2-й этаж")
                            .desired_width(130.0),
                    );
                    ui.label("Помещение");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.location_room_input)
                            .hint_text("Кабинет")
                            .desired_width(150.0),
                    );
                    if ui.button("Сохранить привязку").clicked() {
                        let mac = self.location_mac_input.trim();
                        let hostname = self.location_hostname_input.trim();
                        let ip = self.location_ip_input.trim();
                        let floor = self.location_floor_input.trim();
                        let room = self.location_room_input.trim();
                        let has_identifier = !mac.is_empty() || !hostname.is_empty() || !ip.is_empty();

                        if floor.is_empty() || !has_identifier {
                            self.error = Some(
                                "Укажите этаж и хотя бы один идентификатор: MAC, hostname или IP.".into(),
                            );
                        } else {
                            let mapping = identity::DeviceLocation {
                                mac_address: (!mac.is_empty()).then(|| mac.to_string()),
                                ip_address: (!ip.is_empty()).then(|| ip.to_string()),
                                hostname: (!hostname.is_empty()).then(|| hostname.to_string()),
                                floor: floor.to_string(),
                                room: (!room.is_empty()).then(|| room.to_string()),
                            };
                            let mac_key = mapping.mac_address.as_deref().map(normalize_mac);
                            let hostname_key = mapping.hostname.as_deref().map(str::to_ascii_lowercase);
                            let ip_key = mapping.ip_address.clone();
                            let existing = self.config.transfer_monitor.device_locations.iter().position(|stored| {
                                let same_mac = mac_key.as_deref().is_some_and(|key| {
                                    stored.mac_address.as_deref().is_some_and(|value| normalize_mac(value) == key)
                                });
                                let same_hostname = hostname_key.as_deref().is_some_and(|key| {
                                    stored.hostname.as_deref().is_some_and(|value| value.eq_ignore_ascii_case(key))
                                });
                                let same_ip = ip_key.as_deref().is_some_and(|key| {
                                    stored.ip_address.as_deref().is_some_and(|value| value.trim() == key)
                                });
                                same_mac || same_hostname || same_ip
                            });

                            if let Some(index) = existing {
                                self.config.transfer_monitor.device_locations[index] = mapping;
                            } else {
                                self.config.transfer_monitor.device_locations.push(mapping);
                            }
                            self.persist();
                            self.location_mac_input.clear();
                            self.location_hostname_input.clear();
                            self.location_ip_input.clear();
                            self.location_floor_input.clear();
                            self.location_room_input.clear();
                            self.notice = Some("Привязка устройства к месту сохранена.".into());
                        }
                    }
                });

                ui.separator();
                let mappings = self.config.transfer_monitor.device_locations.clone();
                if mappings.is_empty() {
                    ui.label(
                        egui::RichText::new("Привязок пока нет. Для точного этажа добавьте устройство по MAC-адресу.")
                            .small()
                            .color(egui::Color32::GRAY),
                    );
                } else {
                    let mut remove_index = None;
                    for (index, mapping) in mappings.iter().enumerate() {
                        ui.horizontal_wrapped(|ui| {
                            let identifiers = [
                                mapping.mac_address.as_deref(),
                                mapping.hostname.as_deref(),
                                mapping.ip_address.as_deref(),
                            ]
                            .into_iter()
                            .flatten()
                            .collect::<Vec<_>>()
                            .join(" · ");
                            let place = mapping.room.as_deref()
                                .map(|room| format!("{} · {}", mapping.floor, room))
                                .unwrap_or_else(|| mapping.floor.clone());
                            ui.label(egui::RichText::new(identifiers).monospace());
                            ui.label("→");
                            ui.label(egui::RichText::new(place).strong());
                            if ui.small_button("Удалить").clicked() {
                                remove_index = Some(index);
                            }
                        });
                    }
                    if let Some(index) = remove_index {
                        self.config.transfer_monitor.device_locations.remove(index);
                        self.persist();
                        self.notice = Some("Привязка удалена.".into());
                    }
                }
                });
            });

        ui.add_space(12.0);
        ui.horizontal(|ui| {
            ui.heading("События файловых операций");
            ui.label(
                egui::RichText::new(format!("В памяти: {} · всего хранится в JSONL-журнале", self.transfer_events.len()))
                    .small()
                    .color(egui::Color32::GRAY),
            );
        });
        ui.horizontal(|ui| {
            ui.label("Фильтр");
            ui.add(
                egui::TextEdit::singleline(&mut self.transfer_filter_input)
                    .hint_text("компьютер, IP, пользователь, путь или действие")
                    .desired_width(360.0),
            );
        });
        ui.separator();

        if self.transfer_events.is_empty() {
            ui.group(|ui| {
                ui.label("Событий пока нет.");
                ui.label(
                    egui::RichText::new("После настройки пересылки SMB-журнала здесь появятся операции чтения, записи, создания, удаления и переименования.")
                        .color(egui::Color32::GRAY),
                );
            });
        } else {
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    egui::Grid::new("transfer_events_grid")
                        .striped(true)
                        .num_columns(6)
                        .spacing([12.0, 8.0])
                        .show(ui, |ui| {
                            for heading in ["Время получения", "Компьютер", "IP клиента", "Пользователь", "Действие", "Размер"] {
                                ui.strong(heading);
                            }
                            ui.end_row();

                            for event in &self.transfer_events {
                                let search = format!(
                                    "{} {} {} {} {} {} {} {} {} {} {} {}",
                                    event.source_host.as_deref().unwrap_or(""),
                                    event.device_alias.as_deref().unwrap_or(""),
                                    event.source_mac.as_deref().unwrap_or(""),
                                    event.floor.as_deref().unwrap_or(""),
                                    event.room.as_deref().unwrap_or(""),
                                    event.deco_node_name.as_deref().unwrap_or(""),
                                    event.source_ip,
                                    event.user,
                                    event.operation,
                                    event.path,
                                    event.destination_path.as_deref().unwrap_or(""),
                                    event.location_confidence.as_deref().unwrap_or(""),
                                )
                                .to_lowercase();
                                if !search.contains(&self.transfer_filter_input.to_lowercase()) {
                                    continue;
                                }

                                ui.label(
                                    egui::RichText::new(&event.received_at)
                                        .small()
                                        .monospace(),
                                );
                                ui.vertical(|ui| {
                                    ui.label(if let Some(hostname) = event.source_host.as_deref() {
                                        hostname
                                    } else if event.identity_pending {
                                        "Определяем имя компьютера…"
                                    } else {
                                        "Имя не определено"
                                    });
                                    if let Some(floor) = event.floor.as_deref() {
                                        let place = event.room.as_deref()
                                            .map(|room| format!("{floor} · {room}"))
                                            .unwrap_or_else(|| floor.to_string());
                                        ui.label(
                                            egui::RichText::new(place)
                                                .small()
                                                .color(egui::Color32::from_rgb(90, 170, 220)),
                                        );
                                    }
                                    if let Some(mac) = event.source_mac.as_deref() {
                                        ui.label(
                                            egui::RichText::new(format!("MAC {mac}"))
                                                .small()
                                                .monospace()
                                                .color(egui::Color32::GRAY),
                                        );
                                    }
                                    if let Some(alias) = event.device_alias.as_deref() {
                                        ui.label(
                                            egui::RichText::new(format!("Имя в Deco: {alias}"))
                                                .small()
                                                .color(egui::Color32::GRAY),
                                        );
                                    }
                                    if let Some(source) = event.hostname_source.as_deref() {
                                        ui.label(
                                            egui::RichText::new(source)
                                                .small()
                                                .color(egui::Color32::GRAY),
                                        );
                                    }
                                    if let Some(node) = event.deco_node_name.as_deref() {
                                        let link = event.connection_type.as_deref().unwrap_or("тип связи не указан");
                                        let confidence = event.location_confidence.as_deref().unwrap_or("точность неизвестна");
                                        ui.label(
                                            egui::RichText::new(format!("{} · {} · {}", node, link, confidence))
                                                .small()
                                                .color(egui::Color32::from_rgb(90, 170, 220)),
                                        );
                                    }
                                    if let Some(observed_at) = event.location_observed_at.as_deref() {
                                        ui.label(
                                            egui::RichText::new(format!("Снимок Deco: {observed_at}"))
                                                .small()
                                                .color(egui::Color32::GRAY),
                                        );
                                    }
                                    ui.label(
                                        egui::RichText::new(&event.protocol)
                                            .small()
                                            .color(egui::Color32::GRAY),
                                    );
                                });
                                ui.label(
                                    egui::RichText::new(&event.source_ip)
                                        .small()
                                        .monospace(),
                                );
                                ui.label(&event.user);
                                ui.label(transfer::operation_label(&event.operation));
                                ui.label(transfer::format_size(
                                    event.size_bytes,
                                    &event.size_raw,
                                ));
                                ui.end_row();

                                ui.label("");
                                ui.label("");
                                ui.label("");
                                ui.label("");
                                ui.vertical(|ui| {
                                    ui.label(
                                        egui::RichText::new(&event.path)
                                            .small()
                                            .monospace(),
                                    );
                                    if let Some(destination) = event.destination_path.as_deref() {
                                        ui.label(
                                            egui::RichText::new(format!("→ {destination}"))
                                                .small()
                                                .monospace()
                                                .color(egui::Color32::from_rgb(80, 170, 220)),
                                        );
                                    }
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "{} · NAS {}",
                                            event.object_type, event.nas_address
                                        ))
                                        .small()
                                        .color(egui::Color32::GRAY),
                                    );
                                    ui.collapsing("Исходная запись syslog", |ui| {
                                        ui.monospace(&event.raw_message);
                                    });
                                });
                                ui.label("");
                                ui.end_row();
                            }
                        });
                });
        }

        ui.add_space(8.0);
        ui.label(
            egui::RichText::new(format!(
                "Полный журнал сохраняется в synoguard-transfers.jsonl. Отображаемый список ограничен {} последними событиями.",
                MAX_EVENTS
            ))
            .small()
            .color(egui::Color32::GRAY),
        );
    }

    fn servers(&mut self, ui: &mut egui::Ui) {
        ui.heading(
            egui::RichText::new("Управление серверами")
                .size(25.0)
                .strong(),
        );
        ui.label(
            egui::RichText::new("Добавляйте устройства по IP-адресу или имени в локальной сети.")
                .color(egui::Color32::GRAY),
        );
        ui.add_space(10.0);
        egui::Frame::group(ui.style())
            .fill(if self.config.dark_theme {
                egui::Color32::from_rgb(24, 34, 52)
            } else {
                egui::Color32::WHITE
            })
            .stroke(egui::Stroke::new(
                1.0_f32,
                egui::Color32::from_rgb(65, 125, 175),
            ))
            .corner_radius(egui::CornerRadius::same(16))
            .inner_margin(egui::Margin::same(14))
            .show(ui, |ui| {
                ui.label(if self.editing.is_some() {
                    "РЕДАКТИРОВАНИЕ СЕРВЕРА"
                } else {
                    "ДОБАВЛЕНИЕ СЕРВЕРА"
                });
                ui.horizontal(|ui| {
                    ui.label("Имя");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.name_input)
                            .hint_text("Основной NAS")
                            .desired_width(180.0),
                    );
                    ui.label("Адрес");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.address_input)
                            .hint_text("192.168.1.100")
                            .desired_width(200.0),
                    );
                    if ui
                        .button(if self.editing.is_some() {
                            "Сохранить изменения"
                        } else {
                            "Добавить сервер"
                        })
                        .clicked()
                    {
                        self.add_or_update_server();
                    }
                    if self.editing.is_some() && ui.button("Отмена").clicked() {
                        self.editing = None;
                        self.name_input.clear();
                        self.address_input.clear();
                    }
                });
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label("Интервал проверки (сек.)");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.interval_input).desired_width(55.0),
                    );
                    ui.label("Таймаут (сек.)");
                    ui.add(egui::TextEdit::singleline(&mut self.timeout_input).desired_width(55.0));
                    if ui.button("Применить настройки").clicked() {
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
                                    "Интервал и таймаут должны быть целыми числами больше нуля."
                                        .into(),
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
                if ui.button("Изменить").clicked() {
                    self.editing = Some(index);
                    self.name_input = node.name.clone();
                    self.address_input = node.address.clone();
                }
                if ui.button("Удалить").clicked() {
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
        ui.heading(egui::RichText::new("Журнал событий").size(25.0).strong());
        ui.horizontal(|ui| {
            ui.label("Фильтр");
            ui.add(
                egui::TextEdit::singleline(&mut self.filter_input)
                    .hint_text("сервер, адрес или сообщение")
                    .desired_width(260.0),
            );
            if ui.button("Очистить историю на экране").clicked() {
                self.events.clear();
            }
            ui.label(
                egui::RichText::new(format!("Событий: {}", self.events.len()))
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
    fn reads_device_path_from_each_disk_record() {
        let first = serde_json::json!({
            "device": "/dev/sata1",
            "model": "Disk One"
        });
        let second = serde_json::json!({
            "device": "/dev/sata2",
            "model": "Disk Two"
        });

        assert_eq!(disk_device_path(&first).as_deref(), Some("/dev/sata1"));
        assert_eq!(disk_device_path(&second).as_deref(), Some("/dev/sata2"));
    }

    #[test]
    fn normalizes_a_dsm_disk_id_to_its_device_path() {
        let disk = serde_json::json!({ "id": "sata3" });
        assert_eq!(disk_device_path(&disk).as_deref(), Some("/dev/sata3"));
    }

    #[test]
    fn does_not_turn_a_slot_number_into_a_device_path() {
        let disk = serde_json::json!({ "id": "1" });
        assert_eq!(disk_device_path(&disk), None);
    }

    #[test]
    fn accepts_common_synology_disk_identifiers() {
        for (id, expected) in [
            ("sda", "/dev/sda"),
            ("sdb1", "/dev/sdb1"),
            ("sata2", "/dev/sata2"),
            ("nvme0n1", "/dev/nvme0n1"),
        ] {
            let disk = serde_json::json!({ "id": id });
            assert_eq!(disk_device_path(&disk).as_deref(), Some(expected));
        }
    }

    #[test]
    fn does_not_pick_a_device_path_from_unrelated_nested_data() {
        let disk = serde_json::json!({
            "model": "Disk without a mapped device",
            "metadata": { "device": "/dev/sata1" }
        });
        assert_eq!(disk_device_path(&disk), None);
    }

    #[test]
    fn power_on_hours_are_read_from_each_disks_own_smart_response() {
        let first = dsm::SmartAttribute {
            id: "9".into(),
            name: "Power_On_Hours".into(),
            current: "100".into(),
            worst: "100".into(),
            threshold: "0".into(),
            raw: "12345".into(),
            status: "OK".into(),
        };
        let second = dsm::SmartAttribute {
            raw: "67890".into(),
            ..first.clone()
        };

        assert_eq!(
            read_power_on_hours(std::slice::from_ref(&first)).0,
            parse_power_on_time("12345")
        );
        assert_eq!(
            read_power_on_hours(std::slice::from_ref(&second)).0,
            parse_power_on_time("67890")
        );
    }

    #[test]
    fn parses_synology_duration_with_fractional_seconds() {
        let time = parse_power_on_time("6612h+29m+41.521s").unwrap();
        assert_eq!(time.total_millis, 23_804_981_521);
        assert_eq!(format_power_on_duration(time), "6612 ч 29 мин 41,521 с");
    }

    #[test]
    fn parses_common_hdd_and_ssd_power_on_time_formats() {
        for (raw, expected) in [
            ("6612h+29m+41.521s", 23_804_981_521),
            ("6612 h 29 min 41.521 sec", 23_804_981_521),
            ("6612 hours", 23_803_200_000),
            ("396720 minutes", 23_803_200_000),
            ("275.5 days", 23_803_200_000),
        ] {
            assert_eq!(
                parse_power_on_time(raw).map(|time| time.total_millis),
                Some(expected),
                "failed to parse {raw}"
            );
        }
    }

    #[test]
    fn finds_power_on_time_by_common_smart_attribute_names() {
        for name in [
            "Power_On_Hours",
            "Power_On_Hours_and_Milliseconds",
            "Accumulated_power_on_time",
            "Accumulated_power_on_hours",
        ] {
            let attribute = dsm::SmartAttribute {
                id: "9".into(),
                name: name.into(),
                current: "100".into(),
                worst: "100".into(),
                threshold: "0".into(),
                raw: "1000".into(),
                status: "OK".into(),
            };
            assert_eq!(
                read_power_on_hours(std::slice::from_ref(&attribute)).0,
                parse_power_on_time("1000"),
                "failed to recognize {name}"
            );
        }
    }

    #[test]
    fn keeps_support_for_legacy_integer_hour_values() {
        let time = parse_power_on_time("12345").unwrap();
        assert_eq!(time.total_millis, 44_442_000_000);
        assert_eq!(format_power_on_duration(time), "12345 ч");
    }

    #[test]
    fn rejects_invalid_power_on_duration_values() {
        for raw in ["", "unknown", "6612h+bad", "-1h", "12x"] {
            assert!(parse_power_on_time(raw).is_none(), "accepted {raw}");
        }
    }

    #[test]
    fn missing_power_on_hours_is_reported_instead_of_fabricated() {
        let attributes = vec![dsm::SmartAttribute {
            id: "1".into(),
            name: "Raw_Read_Error_Rate".into(),
            current: "200".into(),
            worst: "200".into(),
            threshold: "51".into(),
            raw: "0".into(),
            status: "OK".into(),
        }];

        let (hours, raw, note) = read_power_on_hours(&attributes);
        assert_eq!(hours, None);
        assert_eq!(raw, None);
        assert!(note.unwrap().contains("Power_On_Hours"));
    }

    #[test]
    fn accepts_valid_configuration() {
        let config = Config {
            interval_seconds: 5,
            timeout_seconds: 2,
            dark_theme: true,
            transfer_monitor: transfer::Settings::default(),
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
            dark_theme: true,
            transfer_monitor: transfer::Settings::default(),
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

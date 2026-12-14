//! Приём и разбор журнала файловых операций Synology DSM.
//!
//! Источник событий — штатный SMB Transfer Log в DSM, пересылаемый через
//! Log Center по TCP syslog. Принимаются только сообщения от NAS,
//! перечисленных в настройках SynoGuard.

use crate::{deco, identity};
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs::OpenOptions,
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    sync::{
        mpsc::{self, Receiver, Sender},
        Arc, RwLock,
    },
    thread,
    time::Duration,
};

const TRANSFER_LOG_FILE: &str = "synoguard-transfers.jsonl";
const IDENTITY_LOG_FILE: &str = "synoguard-device-identities.jsonl";
const MAX_SYSLOG_MESSAGE: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Settings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_port")]
    pub port: u16,
    /// Explicit MAC/IP/hostname to floor and room mappings.
    #[serde(default)]
    pub device_locations: Vec<identity::DeviceLocation>,
    #[serde(default)]
    pub deco: deco::Settings,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: false,
            port: default_port(),
            device_locations: Vec::new(),
            deco: deco::Settings::default(),
        }
    }
}

fn default_port() -> u16 {
    5514
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerConfig {
    pub settings: Settings,
    pub nas_addresses: Vec<String>,
    pub deco_snapshot: Option<deco::Snapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferEvent {
    /// Время получения события SynoGuard, в RFC 3339.
    pub received_at: String,
    /// IP NAS, с которого пришло syslog-сообщение.
    pub nas_address: String,
    /// IP компьютера-клиента из поля IP в SMB Transfer Log.
    pub source_ip: String,
    /// Имя Windows-компьютера, если его удалось определить.
    #[serde(default)]
    pub source_host: Option<String>,
    /// Источник подтверждённого имени: NBSTAT либо проверенный DNS.
    #[serde(default)]
    pub hostname_source: Option<String>,
    /// MAC-адрес компьютера, полученный из NBSTAT.
    #[serde(default)]
    pub source_mac: Option<String>,
    /// Примерный этаж/помещение только при наличии явной сетевой привязки.
    #[serde(default)]
    pub floor: Option<String>,
    #[serde(default)]
    pub room: Option<String>,
    #[serde(default)]
    pub location_source: Option<String>,
    #[serde(default)]
    pub device_alias: Option<String>,
    #[serde(default)]
    pub deco_node_name: Option<String>,
    #[serde(default)]
    pub wire_type: Option<String>,
    #[serde(default)]
    pub connection_type: Option<String>,
    #[serde(default)]
    pub location_confidence: Option<String>,
    /// Deco mesh snapshot time used for an automatic floor estimate.
    #[serde(default)]
    pub location_observed_at: Option<String>,
    /// Имя ещё устанавливается в фоновой задаче.
    #[serde(default)]
    pub identity_pending: bool,
    pub user: String,
    pub protocol: String,
    pub operation: String,
    pub path: String,
    pub destination_path: Option<String>,
    pub object_type: String,
    pub size_bytes: Option<u64>,
    pub size_raw: String,
    /// Исходная строка сохраняется для последующей проверки разбора.
    pub raw_message: String,
}

#[derive(Debug)]
pub enum Message {
    Event(TransferEvent),
    IdentityResolved {
        source_ip: String,
        identity: identity::IdentityInfo,
    },
    Status(String),
}

pub fn start_monitor(initial: ListenerConfig, tx: Sender<Message>) -> Sender<ListenerConfig> {
    let (config_tx, config_rx) = mpsc::channel();
    thread::spawn(move || monitor_loop(initial, config_rx, tx));
    config_tx
}

#[derive(Clone)]
struct IdentityMappings {
    device_locations: Vec<identity::DeviceLocation>,
    deco_node_locations: Vec<deco::DecoNodeLocation>,
}

#[derive(Clone)]
struct LiveIdentityContext {
    snapshot: Arc<RwLock<Option<deco::Snapshot>>>,
    mappings: Arc<RwLock<IdentityMappings>>,
}

impl LiveIdentityContext {
    fn new(config: &ListenerConfig) -> Self {
        Self {
            snapshot: Arc::new(RwLock::new(config.deco_snapshot.clone())),
            mappings: Arc::new(RwLock::new(IdentityMappings {
                device_locations: config.settings.device_locations.clone(),
                deco_node_locations: config.settings.deco.node_locations.clone(),
            })),
        }
    }

    fn update(&self, config: &ListenerConfig) {
        if let Ok(mut snapshot) = self.snapshot.write() {
            *snapshot = config.deco_snapshot.clone();
        }
        if let Ok(mut mappings) = self.mappings.write() {
            *mappings = IdentityMappings {
                device_locations: config.settings.device_locations.clone(),
                deco_node_locations: config.settings.deco.node_locations.clone(),
            };
        }
    }

    fn current(&self) -> (Option<deco::Snapshot>, IdentityMappings) {
        let snapshot = self.snapshot.read().ok().and_then(|value| value.clone());
        let mappings = self
            .mappings
            .read()
            .ok()
            .map(|value| value.clone())
            .unwrap_or_else(|| IdentityMappings {
                device_locations: Vec::new(),
                deco_node_locations: Vec::new(),
            });
        (snapshot, mappings)
    }
}

fn monitor_loop(
    mut config: ListenerConfig,
    config_rx: Receiver<ListenerConfig>,
    tx: Sender<Message>,
) {
    let (identity_resolver, identity_rx) = identity::Resolver::start();
    let live_identity = LiveIdentityContext::new(&config);

    loop {
        live_identity.update(&config);
        drain_identity_resolutions(
            &identity_rx,
            &config.settings.device_locations,
            &config.settings.deco.node_locations,
            config.deco_snapshot.as_ref(),
            &tx,
        );

        while let Ok(updated) = config_rx.try_recv() {
            config = updated;
        }

        if !config.settings.enabled {
            let _ = tx.send(Message::Status("Приём журнала передач выключен.".into()));
            match config_rx.recv() {
                Ok(updated) => config = updated,
                Err(_) => break,
            }
            continue;
        }

        if config.settings.port == 0 {
            let _ = tx.send(Message::Status("Укажите TCP-порт от 1 до 65535.".into()));
            match config_rx.recv() {
                Ok(updated) => config = updated,
                Err(_) => break,
            }
            continue;
        }

        let allowed_nas = resolve_nas_addresses(&config.nas_addresses);
        if allowed_nas.is_empty() {
            let _ = tx.send(Message::Status(
                "Нет разрешённых NAS-адресов. Добавьте IP Synology в разделе «Серверы».".into(),
            ));
            match config_rx.recv_timeout(Duration::from_secs(1)) {
                Ok(updated) => config = updated,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
            continue;
        }

        let bind_address = SocketAddr::from(([0, 0, 0, 0], config.settings.port));
        let listener = match TcpListener::bind(bind_address) {
            Ok(listener) => listener,
            Err(error) => {
                let _ = tx.send(Message::Status(format!(
                    "Не удалось открыть TCP-порт {}: {error}",
                    config.settings.port
                )));
                match config_rx.recv_timeout(Duration::from_secs(1)) {
                    Ok(updated) => config = updated,
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
                continue;
            }
        };

        if let Err(error) = listener.set_nonblocking(true) {
            let _ = tx.send(Message::Status(format!(
                "Не удалось настроить TCP-приёмник: {error}"
            )));
            continue;
        }

        let _ = tx.send(Message::Status(format!(
            "Ожидание syslog от NAS на TCP-порту {}. Разрешённых NAS: {}.",
            config.settings.port,
            allowed_nas.len()
        )));
        let mut active_config = config.clone();

        loop {
            drain_identity_resolutions(
                &identity_rx,
                &config.settings.device_locations,
                &config.settings.deco.node_locations,
                config.deco_snapshot.as_ref(),
                &tx,
            );

            while let Ok(updated) = config_rx.try_recv() {
                config = updated;
            }
            live_identity.update(&config);
            if listener_binding_changed(&active_config, &config) {
                break;
            }

            match listener.accept() {
                Ok((stream, peer)) => {
                    if allowed_nas.contains(&peer.ip()) {
                        let sender = tx.clone();
                        let nas_ip = peer.ip();
                        let resolver = identity_resolver.clone();
                        let live_identity = live_identity.clone();
                        thread::spawn(move || {
                            handle_connection(stream, nas_ip, sender, resolver, live_identity)
                        });
                    }
                    // Неизвестные отправители игнорируются без сохранения их данных.
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(100));
                }
                Err(error) => {
                    let _ = tx.send(Message::Status(format!(
                        "Ошибка TCP-приёмника: {error}"
                    )));
                    thread::sleep(Duration::from_millis(500));
                }
            }
        }
    }

    let _ = tx.send(Message::Status("Приём журнала передач остановлен.".into()));
}

fn drain_identity_resolutions(
    identity_rx: &Receiver<identity::Resolution>,
    locations: &[identity::DeviceLocation],
    node_locations: &[deco::DecoNodeLocation],
    deco_snapshot: Option<&deco::Snapshot>,
    tx: &Sender<Message>,
) {
    while let Ok(resolution) = identity_rx.try_recv() {
        let mut resolved_identity = resolution.identity;
        if let Some(snapshot) = deco_snapshot {
            identity::apply_deco_snapshot(
                resolution.ip,
                &mut resolved_identity,
                snapshot,
                node_locations,
            );
        }
        identity::apply_locations(resolution.ip, &mut resolved_identity, locations);

        if let Err(error) = append_identity_snapshot(resolution.ip, &resolved_identity) {
            let _ = tx.send(Message::Status(format!(
                "Не удалось записать сведения об устройстве: {error}"
            )));
        }

        let _ = tx.send(Message::IdentityResolved {
            source_ip: resolution.ip.to_string(),
            identity: resolved_identity,
        });
    }
}

#[derive(Serialize)]
struct IdentitySnapshot<'a> {
    resolved_at: String,
    source_ip: String,
    #[serde(flatten)]
    identity: &'a identity::IdentityInfo,
}

fn append_identity_snapshot(
    ip: IpAddr,
    device_identity: &identity::IdentityInfo,
) -> Result<(), String> {
    let snapshot = IdentitySnapshot {
        resolved_at: Local::now().to_rfc3339(),
        source_ip: ip.to_string(),
        identity: device_identity,
    };
    let json = serde_json::to_string(&snapshot)
        .map_err(|error| format!("ошибка сериализации сведений об устройстве: {error}"))?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(IDENTITY_LOG_FILE)
        .map_err(|error| error.to_string())?;
    writeln!(file, "{json}").map_err(|error| error.to_string())?;
    file.flush().map_err(|error| error.to_string())
}

fn listener_binding_changed(active: &ListenerConfig, next: &ListenerConfig) -> bool {
    active.settings.enabled != next.settings.enabled
        || active.settings.port != next.settings.port
        || active.nas_addresses != next.nas_addresses
}

fn resolve_nas_addresses(addresses: &[String]) -> HashSet<IpAddr> {
    let mut result = HashSet::new();
    for address in addresses {
        if let Ok(ip) = address.parse::<IpAddr>() {
            result.insert(ip);
            continue;
        }
        if let Ok(resolved) = (address.as_str(), 0).to_socket_addrs() {
            result.extend(resolved.map(|socket| socket.ip()));
        }
    }
    result
}

fn handle_connection(
    mut stream: TcpStream,
    nas_ip: IpAddr,
    tx: Sender<Message>,
    resolver: identity::Resolver,
    live_identity: LiveIdentityContext,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut pending = Vec::new();
    let mut chunk = [0_u8; 8192];

    loop {
        match stream.read(&mut chunk) {
            Ok(0) => {
                if !pending.is_empty() {
                    process_live_line(&pending, nas_ip, &tx, &resolver, &live_identity);
                }
                break;
            }
            Ok(read) => {
                pending.extend_from_slice(&chunk[..read]);
                if pending.len() > MAX_SYSLOG_MESSAGE {
                    pending.clear();
                    let _ = tx.send(Message::Status(
                        "Пропущено syslog-сообщение превышающее 64 КиБ.".into(),
                    ));
                    continue;
                }

                while let Some(newline) = pending.iter().position(|byte| *byte == b'\n') {
                    let line: Vec<u8> = pending.drain(..=newline).collect();
                    process_live_line(&line, nas_ip, &tx, &resolver, &live_identity);
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(_) => {
                if !pending.is_empty() {
                    process_live_line(&pending, nas_ip, &tx, &resolver, &live_identity);
                }
                break;
            }
        }
    }
}

fn process_live_line(
    line: &[u8],
    nas_ip: IpAddr,
    tx: &Sender<Message>,
    resolver: &identity::Resolver,
    live_identity: &LiveIdentityContext,
) {
    let (snapshot, mappings) = live_identity.current();
    process_line(
        line,
        nas_ip,
        tx,
        resolver,
        &mappings.device_locations,
        &mappings.deco_node_locations,
        snapshot.as_ref(),
    );
}

fn process_line(
    line: &[u8],
    nas_ip: IpAddr,
    tx: &Sender<Message>,
    resolver: &identity::Resolver,
    locations: &[identity::DeviceLocation],
    node_locations: &[deco::DecoNodeLocation],
    deco_snapshot: Option<&deco::Snapshot>,
) {
    let raw = String::from_utf8_lossy(line);
    let raw = raw.trim();
    if raw.is_empty() {
        return;
    }

    // Помимо обычного BSD/RFC 3164 принимаем octet-counting префикс RFC 6587.
    let message = raw
        .split_once(' ')
        .filter(|(length, rest)| {
            length.parse::<usize>().ok() == Some(rest.as_bytes().len())
        })
        .map(|(_, rest)| rest)
        .unwrap_or(raw);

    let Some(mut event) = parse_synology_smb_event(message, nas_ip) else {
        return;
    };

    let client_ip = match event.source_ip.parse::<IpAddr>() {
        Ok(ip) => ip,
        Err(_) => return,
    };

    if let Some(mut device_identity) = resolver.lookup_or_request(client_ip) {
        if let Some(snapshot) = deco_snapshot {
            identity::apply_deco_snapshot(client_ip, &mut device_identity, snapshot, node_locations);
        }
        identity::apply_locations(client_ip, &mut device_identity, locations);
        apply_identity(&mut event, &device_identity);
    } else {
        event.identity_pending = true;
    }

    if let Err(error) = append_event(&event) {
        let _ = tx.send(Message::Status(format!(
            "Не удалось записать журнал передач: {error}"
        )));
    }
    let _ = tx.send(Message::Event(event));
}

pub fn apply_deco_snapshot_to_event(
    event: &mut TransferEvent,
    snapshot: &deco::Snapshot,
    device_locations: &[identity::DeviceLocation],
    node_locations: &[deco::DecoNodeLocation],
) {
    let mut resolved = identity::IdentityInfo {
        hostname: event.source_host.clone(),
        hostname_source: event.hostname_source.clone(),
        mac_address: event.source_mac.clone(),
        floor: event.floor.clone(),
        room: event.room.clone(),
        location_source: event.location_source.clone(),
        device_alias: event.device_alias.clone(),
        deco_node_name: event.deco_node_name.clone(),
        wire_type: event.wire_type.clone(),
        connection_type: event.connection_type.clone(),
        location_confidence: event.location_confidence.clone(),
        location_observed_at: event.location_observed_at.clone(),
    };
    if let Ok(ip) = event.source_ip.parse::<IpAddr>() {
        let identity_was_pending = event.identity_pending;
        identity::apply_deco_snapshot(ip, &mut resolved, snapshot, node_locations);
        identity::apply_locations(ip, &mut resolved, device_locations);
        apply_identity(event, &resolved);
        event.identity_pending = identity_was_pending && event.source_host.is_none();
    }
}

pub fn apply_identity(event: &mut TransferEvent, device_identity: &identity::IdentityInfo) {
    event.source_host = device_identity.hostname.clone();
    event.hostname_source = device_identity.hostname_source.clone();
    event.source_mac = device_identity.mac_address.clone();
    event.floor = device_identity.floor.clone();
    event.room = device_identity.room.clone();
    event.location_source = device_identity.location_source.clone();
    event.device_alias = device_identity.device_alias.clone();
    event.deco_node_name = device_identity.deco_node_name.clone();
    event.wire_type = device_identity.wire_type.clone();
    event.connection_type = device_identity.connection_type.clone();
    event.location_confidence = device_identity.location_confidence.clone();
    event.location_observed_at = device_identity.location_observed_at.clone();
    event.identity_pending = false;
}

fn append_event(event: &TransferEvent) -> Result<(), String> {
    let json = serde_json::to_string(event)
        .map_err(|error| format!("ошибка сериализации события: {error}"))?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(TRANSFER_LOG_FILE)
        .map_err(|error| error.to_string())?;
    writeln!(file, "{json}").map_err(|error| error.to_string())?;
    file.flush().map_err(|error| error.to_string())
}

pub fn parse_synology_smb_event(raw: &str, nas_ip: IpAddr) -> Option<TransferEvent> {
    let marker = "WinFileService Event:";
    let marker_position = raw.find(marker)?;
    let body = raw[marker_position + marker.len()..].trim();

    let (operation, rest) = body.split_once(", Path: ")?;
    let (path_value, rest) = rest.split_once(", File/Folder: ")?;
    let (object_type, rest) = rest.split_once(", Size: ")?;
    let (size_raw, rest) = rest.split_once(", User: ")?;
    let (user, source_ip) = rest.split_once(", IP: ")?;

    let source_ip = source_ip.trim();
    source_ip.parse::<IpAddr>().ok()?;
    let (path, destination_path) = match path_value.split_once(" -> ") {
        Some((source, destination)) => (
            source.trim().to_string(),
            Some(destination.trim().to_string()),
        ),
        None => (path_value.trim().to_string(), None),
    };

    if path.is_empty() || user.trim().is_empty() {
        return None;
    }

    Some(TransferEvent {
        received_at: Local::now().to_rfc3339(),
        nas_address: nas_ip.to_string(),
        source_ip: source_ip.to_string(),
        source_host: None,
        hostname_source: None,
        source_mac: None,
        floor: None,
        room: None,
        location_source: None,
        device_alias: None,
        deco_node_name: None,
        wire_type: None,
        connection_type: None,
        location_confidence: None,
        location_observed_at: None,
        identity_pending: false,
        user: user.trim().to_string(),
        protocol: "SMB".into(),
        operation: operation.trim().to_ascii_lowercase(),
        path,
        destination_path,
        object_type: object_type.trim().to_string(),
        size_bytes: parse_size_bytes(size_raw),
        size_raw: size_raw.trim().to_string(),
        raw_message: raw.to_string(),
    })
}

fn parse_size_bytes(raw: &str) -> Option<u64> {
    let mut parts = raw.split_whitespace();
    let value = parts.next()?.replace(',', ".").parse::<f64>().ok()?;
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    let unit = parts.next().unwrap_or("B").to_ascii_lowercase();
    let multiplier = match unit.trim_end_matches('.') {
        "b" | "byte" | "bytes" => 1.0,
        "kb" | "kib" => 1024.0,
        "mb" | "mib" => 1024.0_f64.powi(2),
        "gb" | "gib" => 1024.0_f64.powi(3),
        "tb" | "tib" => 1024.0_f64.powi(4),
        _ => return None,
    };
    let bytes = value * multiplier;
    (bytes.is_finite() && bytes <= u64::MAX as f64).then(|| bytes.round() as u64)
}

pub fn format_size(size: Option<u64>, fallback: &str) -> String {
    let Some(bytes) = size else {
        return fallback.to_string();
    };
    const UNITS: [&str; 5] = ["Б", "КиБ", "МиБ", "ГиБ", "ТиБ"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} {}", UNITS[unit])
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

pub fn operation_label(operation: &str) -> &str {
    match operation.to_ascii_lowercase().as_str() {
        "create" => "Создание",
        "write" => "Запись",
        "read" => "Чтение",
        "delete" => "Удаление",
        "rename" => "Переименование",
        "move" => "Перемещение",
        _ => operation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_and_deco_updates_do_not_restart_syslog_listener() {
        let mut active = ListenerConfig {
            settings: Settings::default(),
            nas_addresses: vec!["192.168.1.20".into()],
            deco_snapshot: None,
        };
        let mut updated = active.clone();
        updated.settings.device_locations.push(identity::DeviceLocation {
            mac_address: Some("00:11:22:33:44:55".into()),
            ip_address: None,
            hostname: None,
            floor: "2-й этаж".into(),
            room: None,
        });
        updated.deco_snapshot = Some(deco::Snapshot {
            captured_at: "2026-12-14T10:00:00Z".into(),
            main_deco_ip: "192.168.68.1".into(),
            nodes: vec![],
            clients: vec![],
        });

        assert!(!listener_binding_changed(&active, &updated));

        updated.settings.port += 1;
        assert!(listener_binding_changed(&active, &updated));
        active = updated.clone();
        updated.nas_addresses.push("192.168.1.21".into());
        assert!(listener_binding_changed(&active, &updated));
    }

    #[test]
    fn parses_synology_smb_transfer_event() {
        let raw = "Sep 15 22:49:45 192.168.1.20 Sep 15 22:49:45 NAS WinFileService Event: write, Path: /shared/folder/file name.txt, File/Folder: File, Size: 1.71 KB, User: alex, IP: 192.168.1.44";
        let event = parse_synology_smb_event(raw, "192.168.1.20".parse().unwrap()).unwrap();

        assert_eq!(event.protocol, "SMB");
        assert_eq!(event.operation, "write");
        assert_eq!(event.path, "/shared/folder/file name.txt");
        assert_eq!(event.user, "alex");
        assert_eq!(event.source_ip, "192.168.1.44");
        assert_eq!(event.size_bytes, Some(1751));
        assert_eq!(event.nas_address, "192.168.1.20");
        assert!(event.source_host.is_none());
    }

    #[test]
    fn parses_rename_as_two_paths() {
        let raw = "Sep 15 22:49:45 192.168.1.20 Sep 15 22:49:45 NAS WinFileService Event: rename, Path: /share/old name.txt -> /share/new name.txt, File/Folder: File, Size: 2 Bytes, User: alex, IP: 192.168.1.44";
        let event = parse_synology_smb_event(raw, "192.168.1.20".parse().unwrap()).unwrap();

        assert_eq!(event.path, "/share/old name.txt");
        assert_eq!(
            event.destination_path.as_deref(),
            Some("/share/new name.txt")
        );
    }

    #[test]
    fn parses_file_size_units() {
        assert_eq!(parse_size_bytes("1.5 KB"), Some(1536));
        assert_eq!(parse_size_bytes("2 MB"), Some(2 * 1024 * 1024));
        assert_eq!(parse_size_bytes("128 Bytes"), Some(128));
        assert_eq!(parse_size_bytes("NA"), None);
    }

    #[test]
    fn ignores_non_transfer_messages_and_invalid_client_ips() {
        assert!(parse_synology_smb_event(
            "NAS Connection: User [alex] signed in",
            "192.168.1.20".parse().unwrap()
        )
        .is_none());

        let invalid = "NAS WinFileService Event: write, Path: /share/file, File/Folder: File, Size: 1 KB, User: alex, IP: unknown";
        assert!(parse_synology_smb_event(invalid, "192.168.1.20".parse().unwrap()).is_none());
    }

    #[test]
    fn applies_resolved_identity_to_transfer_event() {
        let raw = "Sep 15 22:49:45 192.168.1.20 Sep 15 22:49:45 NAS WinFileService Event: write, Path: /share/file, File/Folder: File, Size: 1 KB, User: alex, IP: 192.168.1.44";
        let mut event =
            parse_synology_smb_event(raw, "192.168.1.20".parse().unwrap()).unwrap();
        let device_identity = identity::IdentityInfo {
            hostname: Some("OFFICE-PC".into()),
            hostname_source: Some("NetBIOS NBSTAT".into()),
            mac_address: Some("00:11:22:33:44:55".into()),
            floor: Some("2-й этаж".into()),
            room: Some("Кабинет".into()),
            location_source: Some("Ручная привязка по MAC".into()),
            device_alias: None,
            deco_node_name: None,
            wire_type: None,
            connection_type: None,
            location_confidence: None,
            location_observed_at: None,
        };

        apply_identity(&mut event, &device_identity);

        assert_eq!(event.source_host.as_deref(), Some("OFFICE-PC"));
        assert_eq!(event.source_mac.as_deref(), Some("00:11:22:33:44:55"));
        assert_eq!(event.floor.as_deref(), Some("2-й этаж"));
        assert!(!event.identity_pending);
    }

    #[test]
    fn labels_common_operations_in_russian() {
        assert_eq!(operation_label("write"), "Запись");
        assert_eq!(operation_label("rename"), "Переименование");
    }
}

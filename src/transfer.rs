//! Приём и разбор журнала файловых операций Synology DSM.
//!
//! Источник событий — штатный SMB Transfer Log в DSM, пересылаемый через
//! Log Center по TCP syslog. Принимаются только сообщения от NAS,
//! перечисленных в настройках SynoGuard.

use chrono::Local;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs::OpenOptions,
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    sync::mpsc::{self, Receiver, Sender},
    thread,
    time::Duration,
};

const TRANSFER_LOG_FILE: &str = "synoguard-transfers.jsonl";
const MAX_SYSLOG_MESSAGE: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Settings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_port")]
    pub port: u16,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: false,
            port: default_port(),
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
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferEvent {
    /// Время получения события SynoGuard, в RFC 3339.
    pub received_at: String,
    /// IP NAS, с которого пришло syslog-сообщение.
    pub nas_address: String,
    /// IP компьютера-клиента из поля IP в SMB Transfer Log.
    pub source_ip: String,
    /// Имя компьютера из обратной DNS-записи, если она существует.
    pub source_host: Option<String>,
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
    Status(String),
}

pub fn start_monitor(initial: ListenerConfig, tx: Sender<Message>) -> Sender<ListenerConfig> {
    let (config_tx, config_rx) = mpsc::channel();
    thread::spawn(move || monitor_loop(initial, config_rx, tx));
    config_tx
}

fn monitor_loop(
    mut config: ListenerConfig,
    config_rx: Receiver<ListenerConfig>,
    tx: Sender<Message>,
) {
    loop {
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
        let active_config = config.clone();

        loop {
            while let Ok(updated) = config_rx.try_recv() {
                config = updated;
            }
            if config != active_config {
                break;
            }

            match listener.accept() {
                Ok((stream, peer)) => {
                    if allowed_nas.contains(&peer.ip()) {
                        let sender = tx.clone();
                        let nas_ip = peer.ip();
                        thread::spawn(move || handle_connection(stream, nas_ip, sender));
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

fn handle_connection(mut stream: TcpStream, nas_ip: IpAddr, tx: Sender<Message>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut pending = Vec::new();
    let mut chunk = [0_u8; 8192];

    loop {
        match stream.read(&mut chunk) {
            Ok(0) => {
                if !pending.is_empty() {
                    process_line(&pending, nas_ip, &tx);
                }
                break;
            }
            Ok(read) => {
                pending.extend_from_slice(&chunk[..read]);
                if pending.len() > MAX_SYSLOG_MESSAGE {
                    // Защита от неограниченного накопления повреждённого сообщения.
                    pending.clear();
                    let _ = tx.send(Message::Status(
                        "Пропущено syslog-сообщение превышающее 64 КиБ.".into(),
                    ));
                    continue;
                }

                while let Some(newline) = pending.iter().position(|byte| *byte == b'\n') {
                    let line: Vec<u8> = pending.drain(..=newline).collect();
                    process_line(&line, nas_ip, &tx);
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
                    process_line(&pending, nas_ip, &tx);
                }
                break;
            }
        }
    }
}

fn process_line(line: &[u8], nas_ip: IpAddr, tx: &Sender<Message>) {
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

    let Some(event) = parse_synology_smb_event(message, nas_ip) else {
        return;
    };

    if let Err(error) = append_event(&event) {
        let _ = tx.send(Message::Status(format!(
            "Не удалось записать журнал передач: {error}"
        )));
    }
    let _ = tx.send(Message::Event(event));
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
    let parsed_source_ip = source_ip.parse::<IpAddr>().ok()?;
    let (path, destination_path) = match path_value.split_once(" -> ") {
        Some((source, destination)) => (source.trim().to_string(), Some(destination.trim().to_string())),
        None => (path_value.trim().to_string(), None),
    };

    if path.is_empty() || user.trim().is_empty() {
        return None;
    }

    let source_host = dns_lookup::lookup_addr(&parsed_source_ip)
        .ok()
        .map(|hostname| hostname.trim_end_matches('.').to_string())
        .filter(|hostname| !hostname.is_empty());

    Some(TransferEvent {
        received_at: Local::now().to_rfc3339(),
        nas_address: nas_ip.to_string(),
        source_ip: source_ip.to_string(),
        source_host,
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
    }

    #[test]
    fn parses_rename_as_two_paths() {
        let raw = "Sep 15 22:49:45 192.168.1.20 Sep 15 22:49:45 NAS WinFileService Event: rename, Path: /share/old name.txt -> /share/new name.txt, File/Folder: File, Size: 2 Bytes, User: alex, IP: 192.168.1.44";
        let event = parse_synology_smb_event(raw, "192.168.1.20".parse().unwrap()).unwrap();

        assert_eq!(event.path, "/share/old name.txt");
        assert_eq!(event.destination_path.as_deref(), Some("/share/new name.txt"));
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
    fn labels_common_operations_in_russian() {
        assert_eq!(operation_label("write"), "Запись");
        assert_eq!(operation_label("rename"), "Переименование");
    }
}

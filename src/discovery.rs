//! Обнаружение устройств в локальной IPv4-подсети.
//!
//! Сканирование ограничено частными сетями размером не более 512 адресов.
//! Идентификация выполняется по нескольким независимым источникам:
//! ARP, NBSTAT/DNS, известные NAS и read-only снимок TP-Link Deco.

use crate::{deco, identity};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs},
    process::Command,
    sync::mpsc,
    thread,
    time::Duration,
};

const MAX_SUBNET_ADDRESSES: u32 = 512;
#[cfg(windows)]
const PING_TIMEOUT_MS: &str = "450";
const PING_WORKERS: usize = 24;
const IDENTITY_BATCH_SIZE: usize = 12;
const PROBE_TIMEOUT: Duration = Duration::from_millis(180);
const SERVICE_PORTS: [u16; 6] = [445, 139, 5000, 5001, 631, 9100];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredDevice {
    pub ip_address: String,
    pub mac_address: Option<String>,
    pub hostname: Option<String>,
    pub hostname_source: Option<String>,
    pub display_name: String,
    pub device_type: String,
    pub source: String,
    pub open_ports: Vec<u16>,
    pub deco_node_name: Option<String>,
    pub connection_type: Option<String>,
    pub floor: Option<String>,
    pub room: Option<String>,
    pub location_confidence: Option<String>,
    pub location_hint: Option<String>,
    pub location_status: String,
    pub location_observed_at: Option<String>,
    pub online: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Subnet {
    address: Ipv4Addr,
    prefix: u8,
}

#[derive(Debug, Clone)]
struct HostProbe {
    ip: Ipv4Addr,
    identity: identity::IdentityInfo,
    open_ports: Vec<u16>,
}

pub fn scan(
    nas_nodes: &[(String, String)],
    deco_snapshot: Option<&deco::Snapshot>,
    device_locations: &[identity::DeviceLocation],
    node_locations: &[deco::DecoNodeLocation],
) -> Result<Vec<DiscoveredDevice>, String> {
    let subnets = discover_local_subnets()?;
    let mut addresses = BTreeSet::new();

    for subnet in &subnets {
        let (hosts, count) = subnet_hosts(*subnet);
        if count > MAX_SUBNET_ADDRESSES {
            continue;
        }
        addresses.extend(hosts);
    }

    if addresses.is_empty() && deco_snapshot.is_none() {
        return Err(
            "Не найдена подходящая частная IPv4-подсеть. Поддерживается до 512 адресов на подсеть."
                .into(),
        );
    }

    let responsive = ping_sweep(addresses.iter().copied().collect());
    let neighbors = read_neighbor_table();
    let mut discovered = BTreeMap::<Ipv4Addr, DiscoveredDevice>::new();

    for ip in responsive {
        discovered.entry(ip).or_insert_with(|| empty_device(ip, "Ping"));
    }
    for (ip, mac) in neighbors {
        if !addresses.contains(&ip) {
            continue;
        }
        let device = discovered
            .entry(ip)
            .or_insert_with(|| empty_device(ip, "ARP"));
        device.mac_address = Some(mac);
        device.source = "ARP".into();
        device.online = true;
    }

    let nas_by_ip = resolve_nas(nas_nodes);
    for (ip, name) in &nas_by_ip {
        let device = discovered
            .entry(*ip)
            .or_insert_with(|| empty_device(*ip, "Настроенный сервер"));
        device.display_name = name.clone();
        device.device_type = "NAS".into();
        device.source = "Настроенный сервер".into();
    }

    if let Some(snapshot) = deco_snapshot {
        merge_deco_devices(&mut discovered, snapshot);
    }

    let ips = discovered.keys().copied().collect::<Vec<_>>();
    let probes = resolve_and_probe(&ips);
    for probe in probes {
        let Some(device) = discovered.get_mut(&probe.ip) else {
            continue;
        };
        device.hostname = probe.identity.hostname.clone();
        device.hostname_source = probe.identity.hostname_source.clone();
        if let Some(hostname) = &probe.identity.hostname {
            device.display_name = hostname.clone();
        }
        if device.mac_address.is_none() {
            device.mac_address = probe.identity.mac_address.clone();
        }
        device.open_ports = probe.open_ports;
        if device.display_name.is_empty() || device.display_name == "Устройство" {
            device.display_name = probe
                .identity
                .hostname
                .clone()
                .unwrap_or_else(|| format!("Устройство {}", probe.ip));
        }
    }

    for (ip, device) in discovered.iter_mut() {
        if let Some(name) = nas_by_ip.get(ip) {
            device.display_name = name.clone();
            device.device_type = "Synology NAS".into();
        }

        if device.device_type == "Узел TP-Link Deco" {
            if let Some(snapshot) = deco_snapshot {
                if let Some(node) = snapshot.nodes.iter().find(|node| {
                    node.ip_address.parse::<Ipv4Addr>().ok() == Some(*ip)
                }) {
                    device.display_name = node.name.clone();
                    device.deco_node_name = Some(node.name.clone());
                    device.location_observed_at = Some(snapshot.captured_at.clone());
                    let mapping = node_locations.iter().find(|location| {
                        location.mac_address.as_deref().is_some_and(|mac| {
                            deco::normalize_mac(mac) == deco::normalize_mac(&node.mac_address)
                        }) || location.device_id.as_deref().is_some_and(|id| {
                            node.device_id.as_deref() == Some(id)
                        })
                    });
                    if let Some(location) = mapping {
                        device.floor = Some(location.floor.clone());
                        device.room = location.room.clone();
                        device.location_confidence =
                            Some("Место назначено для самой Deco-точки".into());
                        device.location_hint = Some(format_place(
                            &location.floor,
                            location.room.as_deref(),
                        ));
                        device.location_status =
                            "Это сама mesh-точка; место взято из её сохранённой привязки.".into();
                    } else {
                        device.location_hint =
                            Some(format!("Mesh-точка «{}»", node.name));
                        device.location_status = "Найдена сама Deco-точка. Этаж и помещение для неё ещё не подписаны.".into();
                    }
                } else {
                    device.location_status = "Deco добавил устройство в список, но его узел не найден в текущем снимке.".into();
                }
            } else {
                device.location_status = "Нет снимка Deco; место mesh-точки не подтверждено.".into();
            }
            continue;
        }

        let mut resolved = identity::IdentityInfo {
            hostname: device.hostname.clone(),
            hostname_source: device.hostname_source.clone(),
            mac_address: device.mac_address.clone(),
            ..identity::IdentityInfo::default()
        };
        if let Some(snapshot) = deco_snapshot {
            identity::apply_deco_snapshot(
                IpAddr::V4(*ip),
                &mut resolved,
                snapshot,
                node_locations,
            );
        }
        identity::apply_locations(IpAddr::V4(*ip), &mut resolved, device_locations);

        device.hostname = resolved.hostname.clone();
        device.hostname_source = resolved.hostname_source.clone();
        if device.mac_address.is_none() {
            device.mac_address = resolved.mac_address.clone();
        }
        device.deco_node_name = resolved.deco_node_name.clone();
        device.connection_type = resolved.connection_type.clone();
        device.floor = resolved.floor.clone();
        device.room = resolved.room.clone();
        device.location_confidence = resolved.location_confidence.clone();
        device.location_observed_at = resolved.location_observed_at.clone();

        if let Some(snapshot) = deco_snapshot {
            let client = find_deco_client(
                *ip,
                device.mac_address.as_deref(),
                snapshot,
            );
            if let Some(client) = client {
                device.source = "TP-Link Deco + локальная сеть".into();
                if device.hostname.is_none() && !client.name.trim().is_empty() {
                    device.display_name = client.name.clone();
                }
                if device.device_type == "Неизвестное устройство" {
                    device.device_type = format!("Клиент Deco · {}", client.client_type);
                }
            }
        }

        set_location_diagnostic(*ip, device, &resolved, deco_snapshot);

        if device.device_type == "Неизвестное устройство" {
            device.device_type = classify_device(device);
        }
    }

    let mut result = discovered.into_values().collect::<Vec<_>>();
    result.sort_by(|left, right| {
        left.device_type
            .cmp(&right.device_type)
            .then_with(|| left.display_name.to_lowercase().cmp(&right.display_name.to_lowercase()))
            .then_with(|| left.ip_address.cmp(&right.ip_address))
    });
    Ok(result)
}

fn empty_device(ip: Ipv4Addr, source: &str) -> DiscoveredDevice {
    DiscoveredDevice {
        ip_address: ip.to_string(),
        mac_address: None,
        hostname: None,
        hostname_source: None,
        display_name: "Устройство".into(),
        device_type: "Неизвестное устройство".into(),
        source: source.into(),
        open_ports: Vec::new(),
        deco_node_name: None,
        connection_type: None,
        floor: None,
        room: None,
        location_confidence: None,
        location_hint: None,
        location_status: String::new(),
        location_observed_at: None,
        online: true,
    }
}

fn find_deco_client<'a>(
    ip: Ipv4Addr,
    mac_address: Option<&str>,
    snapshot: &'a deco::Snapshot,
) -> Option<&'a deco::DecoClient> {
    let normalized_mac = mac_address.map(deco::normalize_mac);
    snapshot
        .clients
        .iter()
        .find(|client| {
            client.online
                && client.ip_address.parse::<Ipv4Addr>().ok() == Some(ip)
                && normalized_mac
                    .as_deref()
                    .map_or(true, |mac| deco::normalize_mac(&client.mac_address) == mac)
        })
        .or_else(|| {
            normalized_mac.as_deref().and_then(|mac| {
                snapshot.clients.iter().find(|client| {
                    client.online && deco::normalize_mac(&client.mac_address) == mac
                })
            })
        })
}

fn connection_label(client: &deco::DecoClient) -> String {
    let wire = client.wire_type.trim().to_ascii_lowercase();
    let band = client.connection_type.trim().to_ascii_lowercase();
    if wire == "wireless" {
        let frequency = match band.as_str() {
            "band2" | "2.4g" | "2.4ghz" => "2,4 ГГц",
            "band5" | "5g" | "5ghz" => "5 ГГц",
            "band6" | "6g" | "6ghz" => "6 ГГц",
            _ => "",
        };
        if frequency.is_empty() {
            "Wi-Fi".into()
        } else {
            format!("Wi-Fi · {frequency}")
        }
    } else if wire == "wired" {
        "Ethernet".into()
    } else if !client.wire_type.trim().is_empty() {
        client.wire_type.clone()
    } else if !client.connection_type.trim().is_empty() {
        client.connection_type.clone()
    } else {
        "тип подключения не указан".into()
    }
}

fn set_location_diagnostic(
    ip: Ipv4Addr,
    device: &mut DiscoveredDevice,
    resolved: &identity::IdentityInfo,
    snapshot: Option<&deco::Snapshot>,
) {
    let deco_client = snapshot.and_then(|snapshot| {
        find_deco_client(ip, device.mac_address.as_deref(), snapshot)
    });
    if let (Some(snapshot), Some(client)) = (snapshot, deco_client) {
        device.connection_type = Some(connection_label(client));
        device.location_observed_at = Some(snapshot.captured_at.clone());
    }

    if let Some(floor) = resolved.floor.as_deref().filter(|floor| !floor.trim().is_empty()) {
        device.location_hint = Some(format_place(floor, resolved.room.as_deref()));
        let source = resolved
            .location_source
            .clone()
            .unwrap_or_else(|| "Место подтверждено сохранённой привязкой.".into());
        device.location_status = if source.starts_with("TP-Link Deco") {
            match device.connection_type.as_deref() {
                Some(link) => format!("{source} · подключение: {link}"),
                None => source,
            }
        } else {
            source
        };
        return;
    }

    let Some(snapshot) = snapshot else {
        device.location_hint = Some("Точка подключения недоступна без Deco".into());
        device.location_status =
            "Deco не подключён. Локальный поиск определяет IP/MAC, но не физическое место.".into();
        return;
    };

    let Some(client) = deco_client else {
        device.location_hint = Some("Место не определено".into());
        device.location_status =
            "Устройство не найдено среди активных клиентов Deco; проверьте VLAN, гостевую сеть или доступность клиента.".into();
        return;
    };

    let link = connection_label(client);

    let Some(access_host) = client.access_host.as_deref().filter(|value| !value.trim().is_empty()) else {
        device.location_hint = Some(format!("Клиент Deco · {link}"));
        device.location_status =
            "Deco видит устройство, но не вернул access_host — конкретный mesh-узел не определён.".into();
        return;
    };

    let node = snapshot.nodes.iter().find(|node| {
        node.device_id.as_deref().is_some_and(|id| id == access_host)
            || deco::normalize_mac(&node.mac_address) == deco::normalize_mac(access_host)
    });
    let Some(node) = node else {
        device.location_hint = Some(format!("Клиент Deco · {link}"));
        device.location_status =
            "Deco вернул идентификатор точки подключения, но соответствующий узел отсутствует в снимке.".into();
        return;
    };

    device.deco_node_name = Some(node.name.clone());
    device.location_hint = Some(format!("Узел Deco «{}» · {link}", node.name));
    if client.wire_type.eq_ignore_ascii_case("wired") {
        device.location_status =
            "Mesh-узел определён. Для Ethernet за неуправляемым коммутатором фактическое помещение может отличаться.".into();
    } else if client.wire_type.eq_ignore_ascii_case("wireless") {
        device.location_status =
            "Mesh-узел определён по данным Deco. Это ориентир зоны покрытия, а не точная позиция устройства.".into();
    } else {
        device.location_status =
            "Mesh-узел определён, но тип соединения Deco не уточнил.".into();
    }
}

fn format_place(floor: &str, room: Option<&str>) -> String {
    match room.map(str::trim).filter(|room| !room.is_empty()) {
        Some(room) => format!("{floor} · {room}"),
        None => floor.to_string(),
    }
}

fn classify_device(device: &DiscoveredDevice) -> String {
    if device.hostname_source.as_deref() == Some("NetBIOS NBSTAT") {
        return "Windows-компьютер".into();
    }
    if device.hostname.is_some() {
        if device.open_ports.contains(&445) || device.open_ports.contains(&139) {
            return "Компьютер / SMB".into();
        }
        return "Компьютер или сетевое устройство".into();
    }
    if device.open_ports.iter().any(|port| [5000, 5001].contains(port)) {
        return "Возможный Synology NAS".into();
    }
    if device.open_ports.iter().any(|port| [631, 9100].contains(port)) {
        return "Возможный принтер".into();
    }
    if device.open_ports.iter().any(|port| [445, 139].contains(port)) {
        return "SMB-устройство".into();
    }
    "Неизвестное устройство".into()
}

fn merge_deco_devices(
    discovered: &mut BTreeMap<Ipv4Addr, DiscoveredDevice>,
    snapshot: &deco::Snapshot,
) {
    for node in snapshot.nodes.iter().filter(|node| node.online) {
        let Ok(ip) = node.ip_address.parse::<Ipv4Addr>() else {
            continue;
        };
        let device = discovered
            .entry(ip)
            .or_insert_with(|| empty_device(ip, "TP-Link Deco"));
        device.mac_address = Some(node.mac_address.clone());
        device.display_name = node.name.clone();
        device.device_type = "Узел TP-Link Deco".into();
        device.source = "TP-Link Deco".into();
        device.online = true;
    }

    for client in snapshot.clients.iter().filter(|client| client.online) {
        let Ok(ip) = client.ip_address.parse::<Ipv4Addr>() else {
            continue;
        };
        let device = discovered
            .entry(ip)
            .or_insert_with(|| empty_device(ip, "TP-Link Deco"));
        if device.mac_address.is_none() {
            device.mac_address = Some(client.mac_address.clone());
        }
        if device.display_name == "Устройство" && !client.name.trim().is_empty() {
            device.display_name = client.name.clone();
        }
        device.device_type = format!("Клиент Deco · {}", client.client_type);
        device.source = "TP-Link Deco".into();
        device.connection_type = Some(format!(
            "{} / {}",
            client.wire_type, client.connection_type
        ));
        device.online = true;
    }
}

fn resolve_nas(nodes: &[(String, String)]) -> HashMap<Ipv4Addr, String> {
    let mut result = HashMap::new();
    for (name, address) in nodes {
        let resolved = if let Ok(ip) = address.parse::<Ipv4Addr>() {
            vec![ip]
        } else {
            (address.as_str(), 0)
                .to_socket_addrs()
                .map(|values| {
                    values
                        .filter_map(|value| match value.ip() {
                            IpAddr::V4(ip) => Some(ip),
                            IpAddr::V6(_) => None,
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        for ip in resolved {
            result.insert(ip, name.clone());
        }
    }
    result
}

fn resolve_and_probe(addresses: &[Ipv4Addr]) -> Vec<HostProbe> {
    let (tx, rx) = mpsc::channel();
    for batch in addresses.chunks(IDENTITY_BATCH_SIZE) {
        let tx = tx.clone();
        let batch = batch.to_vec();
        thread::spawn(move || {
            for ip in batch {
                let identity = identity::resolve_identity(IpAddr::V4(ip));
                let open_ports = probe_ports(ip);
                let _ = tx.send(HostProbe {
                    ip,
                    identity,
                    open_ports,
                });
            }
        });
    }
    drop(tx);
    rx.into_iter().collect()
}

fn probe_ports(ip: Ipv4Addr) -> Vec<u16> {
    SERVICE_PORTS
        .iter()
        .copied()
        .filter(|port| {
            TcpStream::connect_timeout(&SocketAddr::from((ip, *port)), PROBE_TIMEOUT).is_ok()
        })
        .collect()
}

fn ping_sweep(addresses: Vec<Ipv4Addr>) -> HashSet<Ipv4Addr> {
    let (task_tx, task_rx) = mpsc::channel();
    let task_rx = std::sync::Arc::new(std::sync::Mutex::new(task_rx));
    let (hit_tx, hit_rx) = mpsc::channel();
    let workers = PING_WORKERS.min(addresses.len().max(1));

    for _ in 0..workers {
        let task_rx = std::sync::Arc::clone(&task_rx);
        let hit_tx = hit_tx.clone();
        thread::spawn(move || loop {
            let next = {
                let Ok(receiver) = task_rx.lock() else {
                    break;
                };
                receiver.recv()
            };
            let Ok(ip) = next else {
                break;
            };
            if ping_once(ip) {
                let _ = hit_tx.send(ip);
            }
        });
    }
    drop(hit_tx);

    for ip in addresses {
        let _ = task_tx.send(ip);
    }
    drop(task_tx);

    hit_rx.into_iter().collect()
}

fn ping_once(ip: Ipv4Addr) -> bool {
    let address = ip.to_string();
    #[cfg(windows)]
    let output = Command::new("ping")
        .args(["-4", "-n", "1", "-w", PING_TIMEOUT_MS, &address])
        .output();
    #[cfg(not(windows))]
    let output = Command::new("ping")
        .args(["-c", "1", "-W", "1", &address])
        .output();

    output.is_ok_and(|result| result.status.success())
}

fn read_neighbor_table() -> HashMap<Ipv4Addr, String> {
    #[cfg(windows)]
    let output = Command::new("arp").arg("-a").output();
    #[cfg(not(windows))]
    let output = Command::new("ip").args(["neigh", "show"]).output();

    let Ok(output) = output else {
        return HashMap::new();
    };
    if !output.status.success() {
        return HashMap::new();
    }
    parse_neighbor_table(&String::from_utf8_lossy(&output.stdout))
}

fn parse_neighbor_table(raw: &str) -> HashMap<Ipv4Addr, String> {
    let mut result = HashMap::new();
    for line in raw.lines() {
        let tokens = line.split_whitespace().collect::<Vec<_>>();
        let ip = tokens.iter().find_map(|token| {
            token
                .trim_matches(|character: char| !character.is_ascii_digit() && character != '.')
                .parse::<Ipv4Addr>()
                .ok()
        });
        let mac = tokens.iter().find_map(|token| parse_mac(token));
        if let (Some(ip), Some(mac)) = (ip, mac) {
            result.insert(ip, mac);
        }
    }
    result
}

fn parse_mac(raw: &str) -> Option<String> {
    let value = raw.trim_matches(|character: char| {
        !character.is_ascii_hexdigit() && character != ':' && character != '-'
    });
    let separator = if value.contains('-') { '-' } else { ':' };
    let pieces = value.split(separator).collect::<Vec<_>>();
    if pieces.len() != 6 || pieces.iter().any(|piece| piece.len() != 2) {
        return None;
    }
    if !pieces.iter().all(|piece| piece.chars().all(|ch| ch.is_ascii_hexdigit())) {
        return None;
    }
    let mac = pieces.join(":").to_ascii_lowercase();
    if mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" {
        return None;
    }
    Some(mac)
}

fn discover_local_subnets() -> Result<Vec<Subnet>, String> {
    #[cfg(windows)]
    let output = {
        let script = r#"
$ErrorActionPreference = 'Stop'
$routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty InterfaceIndex -Unique)
$items = @(Get-NetIPAddress -AddressFamily IPv4 -AddressState Preferred -ErrorAction Stop | Where-Object {
    ($routes -contains $_.InterfaceIndex) -and
    ($_.PrefixLength -ge 16) -and ($_.PrefixLength -le 30) -and
    ($_.IPAddress -match '^10\.') -or
    (($routes -contains $_.InterfaceIndex) -and ($_.PrefixLength -ge 16) -and ($_.PrefixLength -le 30) -and ($_.IPAddress -match '^192\.168\.')) -or
    (($routes -contains $_.InterfaceIndex) -and ($_.PrefixLength -ge 16) -and ($_.PrefixLength -le 30) -and ($_.IPAddress -match '^172\.(1[6-9]|2[0-9]|3[01])\.'))
} | Select-Object IPAddress, PrefixLength, InterfaceIndex, InterfaceAlias)
ConvertTo-Json -InputObject $items -Compress
"#;
        Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .output()
            .map_err(|error| format!("не удалось определить локальную подсеть через PowerShell: {error}"))?
    };

    #[cfg(not(windows))]
    let output = Command::new("ip")
        .args(["-j", "-4", "addr", "show"])
        .output()
        .map_err(|error| format!("не удалось определить сетевые интерфейсы: {error}"))?;

    if !output.status.success() {
        return Err("операционная система не смогла перечислить локальные сетевые интерфейсы.".into());
    }
    let raw = String::from_utf8_lossy(&output.stdout);
    let mut subnets = if cfg!(windows) {
        parse_windows_subnets(&raw)
    } else {
        parse_linux_subnets(&raw)
    };
    subnets.sort();
    subnets.dedup();
    Ok(subnets)
}

fn parse_windows_subnets(raw: &str) -> Vec<Subnet> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    values_from_json(value)
        .into_iter()
        .filter_map(|entry| {
            let ip = entry.get("IPAddress")?.as_str()?.parse::<Ipv4Addr>().ok()?;
            let prefix = entry.get("PrefixLength")?.as_u64()? as u8;
            (is_private(ip) && (23..=30).contains(&prefix)).then_some(Subnet {
                address: ip,
                prefix,
            })
        })
        .collect()
}

fn parse_linux_subnets(raw: &str) -> Vec<Subnet> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let mut result = Vec::new();
    for interface in values_from_json(value) {
        let is_up = interface
            .get("flags")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|flags| flags.iter().any(|flag| flag.as_str() == Some("UP")));
        if !is_up {
            continue;
        }
        let Some(addresses) = interface.get("addr_info").and_then(serde_json::Value::as_array) else {
            continue;
        };
        for address in addresses {
            if address.get("family").and_then(serde_json::Value::as_str) != Some("inet") {
                continue;
            }
            let Some(ip) = address
                .get("local")
                .and_then(serde_json::Value::as_str)
                .and_then(|value| value.parse::<Ipv4Addr>().ok())
            else {
                continue;
            };
            let Some(prefix) = address.get("prefixlen").and_then(serde_json::Value::as_u64) else {
                continue;
            };
            let prefix = prefix as u8;
            if is_private(ip) && (23..=30).contains(&prefix) {
                result.push(Subnet {
                    address: ip,
                    prefix,
                });
            }
        }
    }
    result
}

fn values_from_json(value: serde_json::Value) -> Vec<serde_json::Value> {
    match value {
        serde_json::Value::Array(values) => values,
        serde_json::Value::Object(_) => vec![value],
        _ => Vec::new(),
    }
}

fn is_private(ip: Ipv4Addr) -> bool {
    ip.is_private() && !ip.is_loopback() && !ip.is_link_local()
}

fn subnet_hosts(subnet: Subnet) -> (Vec<Ipv4Addr>, u32) {
    let host_bits = 32_u32 - u32::from(subnet.prefix);
    let count = 1_u32.checked_shl(host_bits).unwrap_or(u32::MAX);
    if count > MAX_SUBNET_ADDRESSES || count < 4 {
        return (Vec::new(), count);
    }
    let mask = u32::MAX << host_bits;
    let network = u32::from(subnet.address) & mask;
    let broadcast = network | !mask;
    let hosts = (network + 1..broadcast)
        .filter_map(|address| {
            let ip = Ipv4Addr::from(address);
            (ip != subnet.address).then_some(ip)
        })
        .collect();
    (hosts, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_snapshot(access_host: Option<&str>) -> deco::Snapshot {
        deco::Snapshot {
            captured_at: "2026-12-14T12:00:00Z".into(),
            main_deco_ip: "192.168.68.1".into(),
            nodes: vec![deco::DecoNode {
                device_id: Some("node-2".into()),
                mac_address: "AA:BB:CC:DD:EE:02".into(),
                name: "Bedroom".into(),
                ip_address: "192.168.68.2".into(),
                model: "Deco X10".into(),
                hardware_version: "1.0".into(),
                firmware_version: "1.4.0".into(),
                role: "slave".into(),
                online: true,
                parent_device_id: None,
            }],
            clients: vec![deco::DecoClient {
                mac_address: "00:11:22:33:44:55".into(),
                ip_address: "192.168.68.44".into(),
                name: "OFFICE-PC".into(),
                online: true,
                access_host: access_host.map(str::to_string),
                wire_type: "wireless".into(),
                connection_type: "band5".into(),
                client_type: "pc".into(),
                user_set_name: false,
            }],
        }
    }

    #[test]
    fn shows_deco_node_as_location_without_manual_floor_mapping() {
        let ip = "192.168.68.44".parse().unwrap();
        let snapshot = sample_snapshot(Some("node-2"));
        let mut device = empty_device(ip, "TP-Link Deco");
        device.mac_address = Some("00:11:22:33:44:55".into());
        let mut resolved = identity::IdentityInfo {
            mac_address: device.mac_address.clone(),
            ..identity::IdentityInfo::default()
        };

        identity::apply_deco_snapshot(IpAddr::V4(ip), &mut resolved, &snapshot, &[]);
        device.deco_node_name = resolved.deco_node_name.clone();
        set_location_diagnostic(ip, &mut device, &resolved, Some(&snapshot));

        assert_eq!(device.deco_node_name.as_deref(), Some("Bedroom"));
        assert_eq!(
            device.location_hint.as_deref(),
            Some("Узел Deco «Bedroom» · Wi-Fi · 5 ГГц")
        );
        assert!(device.location_status.contains("ориентир зоны покрытия"));
        assert_eq!(
            device.location_observed_at.as_deref(),
            Some("2026-12-14T12:00:00Z")
        );
    }

    #[test]
    fn explains_when_deco_does_not_return_access_host() {
        let ip = "192.168.68.44".parse().unwrap();
        let snapshot = sample_snapshot(None);
        let mut device = empty_device(ip, "TP-Link Deco");
        device.mac_address = Some("00:11:22:33:44:55".into());
        let resolved = identity::IdentityInfo {
            mac_address: device.mac_address.clone(),
            ..identity::IdentityInfo::default()
        };

        set_location_diagnostic(ip, &mut device, &resolved, Some(&snapshot));

        assert_eq!(
            device.location_hint.as_deref(),
            Some("Клиент Deco · Wi-Fi · 5 ГГц")
        );
        assert!(device.location_status.contains("access_host"));
    }

    #[test]
    fn explains_when_access_host_does_not_match_a_mesh_node() {
        let ip = "192.168.68.44".parse().unwrap();
        let mut snapshot = sample_snapshot(Some("node-missing"));
        snapshot.nodes.clear();
        let mut device = empty_device(ip, "TP-Link Deco");
        device.mac_address = Some("00:11:22:33:44:55".into());
        let resolved = identity::IdentityInfo {
            mac_address: device.mac_address.clone(),
            ..identity::IdentityInfo::default()
        };

        set_location_diagnostic(ip, &mut device, &resolved, Some(&snapshot));

        assert_eq!(
            device.location_hint.as_deref(),
            Some("Клиент Deco · Wi-Fi · 5 ГГц")
        );
        assert!(device.location_status.contains("отсутствует в снимке"));
    }

    #[test]
    fn explains_when_deco_is_not_connected() {
        let ip = "192.168.1.40".parse().unwrap();
        let mut device = empty_device(ip, "Ping");
        set_location_diagnostic(
            ip,
            &mut device,
            &identity::IdentityInfo::default(),
            None,
        );

        assert!(device.location_hint.as_deref().unwrap().contains("без Deco"));
        assert!(device.location_status.contains("не подключён"));
    }

    #[test]
    fn applies_manual_location_to_discovered_device() {
        let ip = "192.168.68.44".parse().unwrap();
        let mut device = empty_device(ip, "ARP");
        device.mac_address = Some("00:11:22:33:44:55".into());
        let mut resolved = identity::IdentityInfo {
            mac_address: device.mac_address.clone(),
            ..identity::IdentityInfo::default()
        };
        let locations = vec![identity::DeviceLocation {
            mac_address: Some("00-11-22-33-44-55".into()),
            ip_address: None,
            hostname: None,
            floor: "2-й этаж".into(),
            room: Some("Кабинет".into()),
        }];

        identity::apply_locations(IpAddr::V4(ip), &mut resolved, &locations);
        set_location_diagnostic(ip, &mut device, &resolved, None);

        assert_eq!(
            device.location_hint.as_deref(),
            Some("2-й этаж · Кабинет")
        );
        assert!(device.location_status.contains("по MAC"));
    }

    #[test]
    fn matches_deco_client_by_mac_when_ip_changed() {
        let mut snapshot = sample_snapshot(Some("node-2"));
        snapshot.clients[0].ip_address = "192.168.68.99".into();
        let found = find_deco_client(
            "192.168.68.44".parse().unwrap(),
            Some("00-11-22-33-44-55"),
            &snapshot,
        );
        assert_eq!(
            found.map(|client| client.ip_address.as_str()),
            Some("192.168.68.99")
        );
    }

    #[test]
    fn parses_windows_neighbor_table() {
        let raw = "Interface: 192.168.1.50 --- 0x7\n  Internet Address      Physical Address      Type\n  192.168.1.1            aa-bb-cc-dd-ee-ff     dynamic\n";
        let entries = parse_neighbor_table(raw);
        assert_eq!(
            entries.get(&"192.168.1.1".parse().unwrap()).map(String::as_str),
            Some("aa:bb:cc:dd:ee:ff")
        );
    }

    #[test]
    fn parses_linux_neighbor_table() {
        let raw = "192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n";
        let entries = parse_neighbor_table(raw);
        assert_eq!(
            entries.get(&"192.168.1.1".parse().unwrap()).map(String::as_str),
            Some("aa:bb:cc:dd:ee:ff")
        );
    }

    #[test]
    fn parses_windows_subnet_output() {
        let raw = r#"[{"IPAddress":"192.168.1.42","PrefixLength":24,"InterfaceIndex":12}]"#;
        let subnets = parse_windows_subnets(raw);
        assert_eq!(subnets, vec![Subnet {
            address: "192.168.1.42".parse().unwrap(),
            prefix: 24
        }]);
    }

    #[test]
    fn parses_linux_subnet_output() {
        let raw = r#"[{"flags":["UP","BROADCAST"],"addr_info":[{"family":"inet","local":"192.168.1.42","prefixlen":24,"scope":"global"}]}]"#;
        let subnets = parse_linux_subnets(raw);
        assert_eq!(subnets, vec![Subnet {
            address: "192.168.1.42".parse().unwrap(),
            prefix: 24
        }]);
    }

    #[test]
    fn ignores_public_and_oversized_subnets() {
        let raw = r#"[{"IPAddress":"8.8.8.8","PrefixLength":24},{"IPAddress":"10.0.0.1","PrefixLength":16}]"#;
        let subnets = parse_windows_subnets(raw);
        assert!(subnets.is_empty());
    }

    #[test]
    fn limits_scan_to_private_subnet_of_512_addresses() {
        let (hosts, count) = subnet_hosts(Subnet {
            address: "192.168.1.42".parse().unwrap(),
            prefix: 24,
        });
        assert_eq!(count, 256);
        assert_eq!(hosts.len(), 253);

        let (hosts, count) = subnet_hosts(Subnet {
            address: "10.0.0.1".parse().unwrap(),
            prefix: 16,
        });
        assert_eq!(count, 65_536);
        assert!(hosts.is_empty());
    }

    #[test]
    fn parses_and_normalizes_mac_addresses() {
        assert_eq!(parse_mac("aa-bb-cc-dd-ee-ff"), Some("aa:bb:cc:dd:ee:ff".into()));
        assert_eq!(parse_mac("aa:bb:cc:dd:ee:ff"), Some("aa:bb:cc:dd:ee:ff".into()));
        assert_eq!(parse_mac("00-00-00-00-00-00"), None);
        assert_eq!(parse_mac("invalid"), None);
    }
}

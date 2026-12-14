//! Windows device identity discovery for transfer auditing.
//!
//! Windows hostnames are resolved using NetBIOS Node Status (NBSTAT) first,
//! then forward-confirmed reverse DNS. Discovery runs on a worker thread so
//! slow or filtered UDP/137 and DNS requests never block syslog ingestion.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket},
    sync::{
        atomic::{AtomicU16, Ordering},
        mpsc::{self, Receiver, Sender},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

const NBNS_PORT: u16 = 137;
const NBSTAT_TIMEOUT: Duration = Duration::from_millis(350);
const POSITIVE_CACHE_TTL: Duration = Duration::from_secs(60);
const NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(15);
static NEXT_TRANSACTION_ID: AtomicU16 = AtomicU16::new(1);

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct IdentityInfo {
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub hostname_source: Option<String>,
    #[serde(default)]
    pub mac_address: Option<String>,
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
    /// Time of the Deco mesh snapshot used for this location, if automatic.
    #[serde(default)]
    pub location_observed_at: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct DeviceLocation {
    #[serde(default)]
    pub mac_address: Option<String>,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    pub floor: String,
    #[serde(default)]
    pub room: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Resolution {
    pub ip: IpAddr,
    pub identity: IdentityInfo,
}

struct CacheEntry {
    identity: IdentityInfo,
    cached_at: Instant,
}

#[derive(Default)]
struct CacheState {
    entries: HashMap<IpAddr, CacheEntry>,
    pending: HashSet<IpAddr>,
}

#[derive(Clone)]
pub struct Resolver {
    request_tx: Sender<IpAddr>,
    state: Arc<Mutex<CacheState>>,
}

impl Resolver {
    pub fn start() -> (Self, Receiver<Resolution>) {
        let (request_tx, request_rx) = mpsc::channel::<IpAddr>();
        let (result_tx, result_rx) = mpsc::channel::<Resolution>();
        let state = Arc::new(Mutex::new(CacheState::default()));
        let worker_state = Arc::clone(&state);

        thread::spawn(move || {
            while let Ok(ip) = request_rx.recv() {
                let identity = resolve(ip);
                if let Ok(mut cache) = worker_state.lock() {
                    cache.pending.remove(&ip);
                    cache.entries.insert(
                        ip,
                        CacheEntry {
                            identity: identity.clone(),
                            cached_at: Instant::now(),
                        },
                    );
                }

                if result_tx.send(Resolution { ip, identity }).is_err() {
                    break;
                }
            }
        });

        (
            Self {
                request_tx,
                state,
            },
            result_rx,
        )
    }

    /// Returns a fresh cached result, or schedules one background lookup.
    /// An empty IdentityInfo is a cached negative result, not a cache miss.
    pub fn lookup_or_request(&self, ip: IpAddr) -> Option<IdentityInfo> {
        let mut state = self.state.lock().ok()?;

        if let Some(entry) = state.entries.get(&ip) {
            let ttl = if entry.identity.hostname.is_some() || entry.identity.mac_address.is_some()
            {
                POSITIVE_CACHE_TTL
            } else {
                NEGATIVE_CACHE_TTL
            };
            if entry.cached_at.elapsed() < ttl {
                return Some(entry.identity.clone());
            }
        }

        state.entries.remove(&ip);
        if state.pending.insert(ip) && self.request_tx.send(ip).is_err() {
            state.pending.remove(&ip);
        }
        None
    }
}

/// Applies explicit administrator-maintained device-to-location mappings.
/// MAC is the strongest key, followed by hostname and then IP.
pub fn apply_locations(ip: IpAddr, identity: &mut IdentityInfo, locations: &[DeviceLocation]) {
    let mac_key = identity.mac_address.as_deref().map(normalize_mac);
    let hostname_key = identity.hostname.as_deref().map(str::to_ascii_lowercase);
    let ip_key = ip.to_string();

    let by_mac = mac_key.as_deref().and_then(|key| {
        locations.iter().find(|location| {
            location
                .mac_address
                .as_deref()
                .map(normalize_mac)
                .as_deref()
                == Some(key)
        })
    });
    let by_hostname = hostname_key.as_deref().and_then(|key| {
        locations.iter().find(|location| {
            location
                .hostname
                .as_deref()
                .is_some_and(|value| value.eq_ignore_ascii_case(key))
        })
    });
    let by_ip = locations.iter().find(|location| {
        location
            .ip_address
            .as_deref()
            .is_some_and(|value| value.trim() == ip_key)
    });

    if let Some(location) = by_mac.or(by_hostname).or(by_ip) {
        let floor = location.floor.trim();
        if !floor.is_empty() {
            identity.floor = Some(floor.to_string());
            identity.room = location
                .room
                .as_deref()
                .map(str::trim)
                .filter(|room| !room.is_empty())
                .map(str::to_string);
            identity.location_source = Some(if by_mac.is_some() {
                "Ручная привязка по MAC".into()
            } else if by_hostname.is_some() {
                "Ручная привязка по hostname".into()
            } else {
                "Ручная привязка по IP".into()
            });
            identity.location_confidence = Some("Подтверждено вручную".into());
            identity.location_observed_at = None;
        }
    }
}

/// Enriches an IP-based identity from the latest read-only Deco mesh snapshot.
/// A manually renamed Deco label is kept as an alias and is never passed off as
/// the Windows hostname. A known NBSTAT MAC mismatch rejects stale IP matches.
pub fn apply_deco_snapshot(
    ip: IpAddr,
    identity: &mut IdentityInfo,
    snapshot: &crate::deco::Snapshot,
    node_locations: &[crate::deco::DecoNodeLocation],
) {
    let expected_mac = identity.mac_address.as_deref().map(normalize_mac);
    let client = snapshot
        .clients
        .iter()
        .find(|client| {
            client.online
                && client.ip_address == ip.to_string()
                && expected_mac
                    .as_deref()
                    .map_or(true, |mac| normalize_mac(&client.mac_address) == mac)
        })
        .or_else(|| {
            expected_mac.as_deref().and_then(|mac| {
                snapshot.clients.iter().find(|client| {
                    client.online && normalize_mac(&client.mac_address) == mac
                })
            })
        });
    let Some(client) = client else {
        return;
    };
    identity.location_observed_at = Some(snapshot.captured_at.clone());

    if let Some(existing_mac) = identity.mac_address.as_deref() {
        if normalize_mac(existing_mac) != normalize_mac(&client.mac_address) {
            return;
        }
    } else {
        identity.mac_address = Some(client.mac_address.clone());
    }

    if client.user_set_name {
        if !client.name.trim().is_empty() {
            identity.device_alias = Some(client.name.clone());
        }
    } else if identity.hostname.is_none()
        && !client.name.trim().is_empty()
        && client.name.parse::<IpAddr>().is_err()
    {
        identity.hostname = Some(client.name.clone());
        identity.hostname_source = Some("TP-Link Deco · имя клиента".into());
    }

    identity.wire_type = (!client.wire_type.is_empty()).then(|| client.wire_type.clone());
    identity.connection_type =
        (!client.connection_type.is_empty()).then(|| client.connection_type.clone());

    let Some(access_host) = client.access_host.as_deref() else {
        return;
    };
    let Some(node) = snapshot.nodes.iter().find(|node| {
        node.device_id.as_deref().is_some_and(|id| id == access_host)
            || crate::deco::normalize_mac(&node.mac_address) == crate::deco::normalize_mac(access_host)
    }) else {
        return;
    };

    identity.deco_node_name = Some(node.name.clone());

    let location = node_locations.iter().find(|location| {
        location
            .device_id
            .as_deref()
            .is_some_and(|id| id == access_host || node.device_id.as_deref() == Some(id))
            || location
                .mac_address
                .as_deref()
                .is_some_and(|mac| normalize_mac(mac) == normalize_mac(&node.mac_address))
    });

    let Some(location) = location else {
        return;
    };
    if location.floor.trim().is_empty() {
        return;
    }

    identity.floor = Some(location.floor.trim().to_string());
    identity.room = location
        .room
        .as_deref()
        .map(str::trim)
        .filter(|room| !room.is_empty())
        .map(str::to_string);
    identity.location_source = Some(format!("TP-Link Deco · {}", node.name));
    identity.location_confidence = Some(if client.wire_type.eq_ignore_ascii_case("wireless") {
        "Mesh-узел Wi-Fi определён; зона ориентировочная".into()
    } else if client.wire_type.eq_ignore_ascii_case("wired") {
        "Узел Ethernet определён; физическое помещение не подтверждено".into()
    } else {
        "Узел Deco определён; физическое помещение неизвестно".into()
    });
}

fn normalize_mac(value: &str) -> String {
    value
        .chars()
        .filter(|character| character.is_ascii_hexdigit())
        .flat_map(char::to_lowercase)
        .collect()
}

/// Resolves a host name and MAC for local-network discovery.
pub fn resolve_identity(ip: IpAddr) -> IdentityInfo {
    resolve(ip)
}

fn resolve(ip: IpAddr) -> IdentityInfo {
    let mut identity = IdentityInfo::default();

    if let Some((hostname, mac_address)) = query_nbstat(ip) {
        identity.hostname = hostname;
        identity.mac_address = mac_address;
        if identity.hostname.is_some() {
            identity.hostname_source = Some("NetBIOS NBSTAT".into());
        }
    }

    if identity.hostname.is_none() {
        if let Some(hostname) = forward_confirmed_ptr(ip) {
            identity.hostname = Some(hostname);
            identity.hostname_source = Some("DNS PTR + A/AAAA".into());
        }
    }

    identity
}

fn forward_confirmed_ptr(ip: IpAddr) -> Option<String> {
    let reverse_name = dns_lookup::lookup_addr(&ip).ok()?;
    let hostname = reverse_name.trim().trim_end_matches('.');
    if hostname.is_empty() || hostname.parse::<IpAddr>().is_ok() {
        return None;
    }

    let resolves_to_client = (hostname, 0)
        .to_socket_addrs()
        .ok()?
        .any(|address| address.ip() == ip);

    resolves_to_client.then(|| hostname.to_string())
}

fn query_nbstat(ip: IpAddr) -> Option<(Option<String>, Option<String>)> {
    let IpAddr::V4(_) = ip else {
        return None;
    };

    let transaction_id = NEXT_TRANSACTION_ID.fetch_add(1, Ordering::Relaxed);
    let request = build_nbstat_request(transaction_id);
    let socket = UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], 0))).ok()?;
    socket.set_read_timeout(Some(NBSTAT_TIMEOUT)).ok()?;
    socket.connect(SocketAddr::new(ip, NBNS_PORT)).ok()?;
    socket.send(&request).ok()?;

    let mut response = [0_u8; 1500];
    let received = socket.recv(&mut response).ok()?;
    parse_nbstat_response(&response[..received], transaction_id)
}

fn build_nbstat_request(transaction_id: u16) -> Vec<u8> {
    let mut packet = Vec::with_capacity(50);
    packet.extend_from_slice(&transaction_id.to_be_bytes());
    packet.extend_from_slice(&0x0000_u16.to_be_bytes()); // Flags
    packet.extend_from_slice(&0x0001_u16.to_be_bytes()); // Questions
    packet.extend_from_slice(&0_u16.to_be_bytes()); // Answers
    packet.extend_from_slice(&0_u16.to_be_bytes()); // Authority
    packet.extend_from_slice(&0_u16.to_be_bytes()); // Additional

    // NetBIOS wildcard name "*" padded to the required 16-byte name.
    packet.push(32);
    let mut name = [b' '; 16];
    name[0] = b'*';
    for byte in name {
        packet.push(b'A' + (byte >> 4));
        packet.push(b'A' + (byte & 0x0f));
    }
    packet.push(0);
    packet.extend_from_slice(&0x0021_u16.to_be_bytes()); // NBSTAT
    packet.extend_from_slice(&0x0001_u16.to_be_bytes()); // IN
    packet
}

fn parse_nbstat_response(packet: &[u8], transaction_id: u16) -> Option<(Option<String>, Option<String>)> {
    if packet.len() < 12 || read_u16(packet, 0)? != transaction_id {
        return None;
    }

    let flags = read_u16(packet, 2)?;
    if flags & 0x8000 == 0 || flags & 0x000f != 0 {
        return None;
    }

    let question_count = read_u16(packet, 4)? as usize;
    let answer_count = read_u16(packet, 6)? as usize;
    let mut offset = 12;

    for _ in 0..question_count {
        skip_dns_name(packet, &mut offset)?;
        offset = offset.checked_add(4)?;
        if offset > packet.len() {
            return None;
        }
    }

    for _ in 0..answer_count {
        skip_dns_name(packet, &mut offset)?;
        let record_type = read_u16(packet, offset)?;
        let _record_class = read_u16(packet, offset.checked_add(2)?)?;
        let data_length = read_u16(packet, offset.checked_add(8)?)? as usize;
        let data_start = offset.checked_add(10)?;
        let data_end = data_start.checked_add(data_length)?;
        if data_end > packet.len() {
            return None;
        }

        if record_type == 0x0021 {
            return parse_nbstat_data(&packet[data_start..data_end]);
        }
        offset = data_end;
    }

    None
}

fn parse_nbstat_data(data: &[u8]) -> Option<(Option<String>, Option<String>)> {
    let name_count = *data.first()? as usize;
    let names_end = 1_usize.checked_add(name_count.checked_mul(18)?)?;
    let mac_end = names_end.checked_add(6)?;
    if mac_end > data.len() {
        return None;
    }

    let mut workstation_name = None;
    let mut server_name = None;

    for index in 0..name_count {
        let start = 1 + index * 18;
        let entry = &data[start..start + 18];
        let name = String::from_utf8_lossy(&entry[..15]).trim().to_string();
        let suffix = entry[15];
        let name_flags = u16::from_be_bytes([entry[16], entry[17]]);

        if name.is_empty()
            || name_flags & 0x8000 != 0
            || !name.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '-' | '_')
            })
        {
            continue;
        }

        match suffix {
            0x00 if workstation_name.is_none() => workstation_name = Some(name),
            0x20 if server_name.is_none() => server_name = Some(name),
            _ => {}
        }
    }

    let mac_bytes = &data[names_end..mac_end];
    let mac_address = if mac_bytes.iter().all(|byte| *byte == 0)
        || mac_bytes.iter().all(|byte| *byte == 0xff)
    {
        None
    } else {
        Some(
            mac_bytes
                .iter()
                .map(|byte| format!("{byte:02X}"))
                .collect::<Vec<_>>()
                .join(":"),
        )
    };

    Some((workstation_name.or(server_name), mac_address))
}

fn skip_dns_name(packet: &[u8], offset: &mut usize) -> Option<()> {
    let mut cursor = *offset;
    let mut jumped = false;
    let mut hops = 0;

    loop {
        hops += 1;
        if hops > 32 {
            return None;
        }
        let length = *packet.get(cursor)?;

        if length & 0xc0 == 0xc0 {
            let second = *packet.get(cursor.checked_add(1)?)?;
            let pointer = (((length & 0x3f) as usize) << 8) | second as usize;
            if pointer >= packet.len() {
                return None;
            }
            if !jumped {
                *offset = cursor.checked_add(2)?;
            }
            cursor = pointer;
            jumped = true;
        } else if length == 0 {
            if !jumped {
                *offset = cursor.checked_add(1)?;
            }
            return Some(());
        } else if length & 0xc0 != 0 {
            return None;
        } else {
            cursor = cursor.checked_add(1 + length as usize)?;
            if cursor > packet.len() {
                return None;
            }
        }
    }
}

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes([
        *data.get(offset)?,
        *data.get(offset.checked_add(1)?)?,
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_a_wildcard_nbstat_request() {
        let packet = build_nbstat_request(0x1234);

        assert_eq!(&packet[..2], &[0x12, 0x34]);
        assert_eq!(&packet[4..6], &[0x00, 0x01]);
        assert_eq!(packet[12], 32);
        assert_eq!(&packet[packet.len() - 4..], &[0x00, 0x21, 0x00, 0x01]);
    }

    #[test]
    fn parses_workstation_name_and_mac_from_nbstat_response() {
        let transaction_id = 0x1234;
        let mut packet = vec![
            0x12, 0x34, 0x80, 0x00,
            0x00, 0x01,
            0x00, 0x01,
            0x00, 0x00, 0x00, 0x00,
        ];

        let mut wildcard = [b' '; 16];
        wildcard[0] = b'*';
        packet.push(32);
        for byte in wildcard {
            packet.push(b'A' + (byte >> 4));
            packet.push(b'A' + (byte & 0x0f));
        }
        packet.push(0);
        packet.extend_from_slice(&[0x00, 0x21, 0x00, 0x01]);

        packet.extend_from_slice(&[0xc0, 0x0c]);
        packet.extend_from_slice(&[0x00, 0x21, 0x00, 0x01]);
        packet.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);

        let mut rdata = vec![1];
        let mut name = [b' '; 15];
        name[..11].copy_from_slice(b"WORKSTATION");
        rdata.extend_from_slice(&name);
        rdata.push(0x00);
        rdata.extend_from_slice(&[0x00, 0x00]);
        rdata.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        packet.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        packet.extend_from_slice(&rdata);

        let result = parse_nbstat_response(&packet, transaction_id).unwrap();
        assert_eq!(result.0.as_deref(), Some("WORKSTATION"));
        assert_eq!(result.1.as_deref(), Some("00:11:22:33:44:55"));
    }

    #[test]
    fn maps_wifi_client_to_its_configured_deco_node_floor() {
        let snapshot = crate::deco::Snapshot {
            captured_at: "2026-12-14T10:00:00Z".into(),
            main_deco_ip: "192.168.68.1".into(),
            nodes: vec![crate::deco::DecoNode {
                device_id: Some("node-2".into()),
                mac_address: "AA:BB:CC:DD:EE:02".into(),
                name: "Second floor".into(),
                ip_address: "192.168.68.2".into(),
                model: "Deco X10".into(),
                hardware_version: "1.0".into(),
                firmware_version: "1.4.0".into(),
                role: "slave".into(),
                online: true,
                parent_device_id: Some("node-main".into()),
            }],
            clients: vec![crate::deco::DecoClient {
                mac_address: "00:11:22:33:44:55".into(),
                ip_address: "192.168.68.44".into(),
                name: "OFFICE-PC".into(),
                online: true,
                access_host: Some("node-2".into()),
                wire_type: "wireless".into(),
                connection_type: "band5".into(),
                client_type: "pc".into(),
                user_set_name: false,
            }],
        };
        let locations = vec![crate::deco::DecoNodeLocation {
            device_id: Some("node-2".into()),
            mac_address: Some("AA-BB-CC-DD-EE-02".into()),
            node_name: "Second floor".into(),
            floor: "2-й этаж".into(),
            room: Some("Коридор".into()),
        }];
        let mut identity = IdentityInfo {
            hostname: Some("OFFICE-PC".into()),
            hostname_source: Some("NetBIOS NBSTAT".into()),
            mac_address: Some("00:11:22:33:44:55".into()),
            ..IdentityInfo::default()
        };

        apply_deco_snapshot(
            "192.168.68.44".parse().unwrap(),
            &mut identity,
            &snapshot,
            &locations,
        );

        assert_eq!(identity.hostname.as_deref(), Some("OFFICE-PC"));
        assert_eq!(identity.floor.as_deref(), Some("2-й этаж"));
        assert_eq!(identity.room.as_deref(), Some("Коридор"));
        assert_eq!(identity.deco_node_name.as_deref(), Some("Second floor"));
        assert_eq!(
            identity.location_confidence.as_deref(),
            Some("Mesh-узел Wi-Fi определён; зона ориентировочная")
        );
    }

    #[test]
    fn matches_deco_client_by_mac_when_dhcp_changed_its_ip() {
        let snapshot = crate::deco::Snapshot {
            captured_at: "2026-12-14T10:00:00Z".into(),
            main_deco_ip: "192.168.68.1".into(),
            nodes: vec![crate::deco::DecoNode {
                device_id: Some("node-2".into()),
                mac_address: "AA:BB:CC:DD:EE:02".into(),
                name: "Upper floor".into(),
                ip_address: "192.168.68.2".into(),
                model: "Deco X10".into(),
                hardware_version: "1.0".into(),
                firmware_version: "1.4.0".into(),
                role: "slave".into(),
                online: true,
                parent_device_id: None,
            }],
            clients: vec![crate::deco::DecoClient {
                mac_address: "00:11:22:33:44:55".into(),
                ip_address: "192.168.68.99".into(),
                name: "OFFICE-PC".into(),
                online: true,
                access_host: Some("node-2".into()),
                wire_type: "wireless".into(),
                connection_type: "band5".into(),
                client_type: "pc".into(),
                user_set_name: false,
            }],
        };
        let mut identity = IdentityInfo {
            hostname: Some("OFFICE-PC".into()),
            hostname_source: Some("NetBIOS NBSTAT".into()),
            mac_address: Some("00-11-22-33-44-55".into()),
            ..IdentityInfo::default()
        };
        let locations = vec![crate::deco::DecoNodeLocation {
            device_id: Some("node-2".into()),
            mac_address: Some("AA:BB:CC:DD:EE:02".into()),
            node_name: "Upper floor".into(),
            floor: "2-й этаж".into(),
            room: Some("Коридор".into()),
        }];

        apply_deco_snapshot(
            "192.168.68.44".parse().unwrap(),
            &mut identity,
            &snapshot,
            &locations,
        );

        assert_eq!(identity.mac_address.as_deref(), Some("00-11-22-33-44-55"));
        assert_eq!(identity.deco_node_name.as_deref(), Some("Upper floor"));
        assert_eq!(identity.floor.as_deref(), Some("2-й этаж"));
    }

    #[test]
    fn maps_deco_client_when_access_host_contains_node_mac() {
        let snapshot = crate::deco::Snapshot {
            captured_at: "2026-12-14T10:00:00Z".into(),
            main_deco_ip: "192.168.68.1".into(),
            nodes: vec![crate::deco::DecoNode {
                device_id: None,
                mac_address: "AA:BB:CC:DD:EE:02".into(),
                name: "Upper floor".into(),
                ip_address: "192.168.68.2".into(),
                model: "Deco X10".into(),
                hardware_version: "1.0".into(),
                firmware_version: "1.4.0".into(),
                role: "slave".into(),
                online: true,
                parent_device_id: None,
            }],
            clients: vec![crate::deco::DecoClient {
                mac_address: "00:11:22:33:44:55".into(),
                ip_address: "192.168.68.44".into(),
                name: "OFFICE-PC".into(),
                online: true,
                access_host: Some("aa-bb-cc-dd-ee-02".into()),
                wire_type: "wireless".into(),
                connection_type: "band5".into(),
                client_type: "pc".into(),
                user_set_name: false,
            }],
        };
        let locations = vec![crate::deco::DecoNodeLocation {
            device_id: None,
            mac_address: Some("AA-BB-CC-DD-EE-02".into()),
            node_name: "Upper floor".into(),
            floor: "3-й этаж".into(),
            room: Some("Рабочая зона".into()),
        }];
        let mut identity = IdentityInfo {
            hostname: Some("OFFICE-PC".into()),
            mac_address: Some("00:11:22:33:44:55".into()),
            ..IdentityInfo::default()
        };

        apply_deco_snapshot(
            "192.168.68.44".parse().unwrap(),
            &mut identity,
            &snapshot,
            &locations,
        );

        assert_eq!(identity.floor.as_deref(), Some("3-й этаж"));
        assert_eq!(identity.deco_node_name.as_deref(), Some("Upper floor"));
    }

    #[test]
    fn deco_user_alias_does_not_replace_windows_hostname() {
        let snapshot = crate::deco::Snapshot {
            captured_at: "2026-12-14T10:00:00Z".into(),
            main_deco_ip: "192.168.68.1".into(),
            nodes: vec![crate::deco::DecoNode {
                device_id: Some("node-main".into()),
                mac_address: "AA:BB:CC:DD:EE:01".into(),
                name: "Main".into(),
                ip_address: "192.168.68.1".into(),
                model: "Deco X10".into(),
                hardware_version: "1.0".into(),
                firmware_version: "1.4.0".into(),
                role: "master".into(),
                online: true,
                parent_device_id: None,
            }],
            clients: vec![crate::deco::DecoClient {
                mac_address: "00:11:22:33:44:55".into(),
                ip_address: "192.168.68.44".into(),
                name: "Accounting PC".into(),
                online: true,
                access_host: Some("node-main".into()),
                wire_type: "wired".into(),
                connection_type: "wired".into(),
                client_type: "pc".into(),
                user_set_name: true,
            }],
        };
        let mut identity = IdentityInfo {
            hostname: Some("OFFICE-PC".into()),
            hostname_source: Some("NetBIOS NBSTAT".into()),
            mac_address: Some("00:11:22:33:44:55".into()),
            ..IdentityInfo::default()
        };

        apply_deco_snapshot(
            "192.168.68.44".parse().unwrap(),
            &mut identity,
            &snapshot,
            &[],
        );

        assert_eq!(identity.hostname.as_deref(), Some("OFFICE-PC"));
        assert_eq!(identity.device_alias.as_deref(), Some("Accounting PC"));
        assert_eq!(identity.deco_node_name.as_deref(), Some("Main"));
        assert_eq!(identity.location_confidence.as_deref(), None);
    }

    #[test]
    fn refuses_deco_ip_match_when_nbstat_mac_conflicts() {
        let snapshot = crate::deco::Snapshot {
            captured_at: "2026-12-14T10:00:00Z".into(),
            main_deco_ip: "192.168.68.1".into(),
            nodes: vec![],
            clients: vec![crate::deco::DecoClient {
                mac_address: "00:11:22:33:44:66".into(),
                ip_address: "192.168.68.44".into(),
                name: "OTHER-PC".into(),
                online: true,
                access_host: None,
                wire_type: "wireless".into(),
                connection_type: "band5".into(),
                client_type: "pc".into(),
                user_set_name: false,
            }],
        };
        let mut identity = IdentityInfo {
            hostname: Some("OFFICE-PC".into()),
            mac_address: Some("00:11:22:33:44:55".into()),
            ..IdentityInfo::default()
        };

        apply_deco_snapshot(
            "192.168.68.44".parse().unwrap(),
            &mut identity,
            &snapshot,
            &[],
        );

        assert_eq!(identity.hostname.as_deref(), Some("OFFICE-PC"));
        assert_eq!(identity.mac_address.as_deref(), Some("00:11:22:33:44:55"));
        assert!(identity.deco_node_name.is_none());
    }

    #[test]
    fn manual_location_prefers_mac_over_hostname_and_ip() {
        let locations = vec![DeviceLocation {
            mac_address: Some("00-11-22-33-44-55".into()),
            ip_address: Some("192.168.1.44".into()),
            hostname: Some("WORKSTATION".into()),
            floor: "2-й этаж".into(),
            room: Some("Кабинет".into()),
        }];
        let mut identity = IdentityInfo {
            hostname: Some("WORKSTATION".into()),
            mac_address: Some("00:11:22:33:44:55".into()),
            ..IdentityInfo::default()
        };

        apply_locations("192.168.1.44".parse().unwrap(), &mut identity, &locations);

        assert_eq!(identity.floor.as_deref(), Some("2-й этаж"));
        assert_eq!(identity.room.as_deref(), Some("Кабинет"));
        assert_eq!(identity.location_source.as_deref(), Some("Ручная привязка по MAC"));
        assert_eq!(
            identity.location_confidence.as_deref(),
            Some("Подтверждено вручную")
        );
    }
}

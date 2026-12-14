//! Read-only integration with the local TP-Link Deco management API.
//! Only private LAN IPv4 addresses are allowed. No router writes are implemented.

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use rand::{rngs::OsRng, Rng};
use rsa::{traits::PublicKeyParts, BigUint, Pkcs1v15Encrypt, RsaPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    net::{IpAddr, Ipv4Addr},
    process::Command,
    sync::mpsc::{self, Receiver, RecvTimeoutError, Sender},
    thread,
    time::Duration,
};

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;

const DEFAULT_POLL_SECONDS: u64 = 60;
const MIN_POLL_SECONDS: u64 = 30;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(12);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Settings {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub account_email: String,
    #[serde(default = "default_poll_seconds")]
    pub poll_interval_seconds: u64,
    #[serde(default)]
    pub node_locations: Vec<DecoNodeLocation>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            host: String::new(),
            account_email: String::new(),
            poll_interval_seconds: DEFAULT_POLL_SECONDS,
            node_locations: Vec::new(),
        }
    }
}

fn default_poll_seconds() -> u64 {
    DEFAULT_POLL_SECONDS
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DecoNodeLocation {
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub mac_address: Option<String>,
    pub node_name: String,
    pub floor: String,
    #[serde(default)]
    pub room: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DecoNode {
    #[serde(default)]
    pub device_id: Option<String>,
    pub mac_address: String,
    pub name: String,
    pub ip_address: String,
    pub model: String,
    pub hardware_version: String,
    pub firmware_version: String,
    pub role: String,
    pub online: bool,
    #[serde(default)]
    pub parent_device_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DecoClient {
    pub mac_address: String,
    pub ip_address: String,
    pub name: String,
    pub online: bool,
    #[serde(default)]
    pub access_host: Option<String>,
    pub wire_type: String,
    pub connection_type: String,
    pub client_type: String,
    pub user_set_name: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Snapshot {
    pub captured_at: String,
    pub main_deco_ip: String,
    pub nodes: Vec<DecoNode>,
    pub clients: Vec<DecoClient>,
}

/// Returns whether Deco reports a client as attached to this mesh node.
/// Firmware may expose the node identifier either as device_id or its MAC.
pub fn client_attached_to_node(client: &DecoClient, node: &DecoNode) -> bool {
    client.access_host.as_deref().is_some_and(|access_host| {
        node.device_id.as_deref().is_some_and(|id| id == access_host)
            || normalize_mac(&node.mac_address) == normalize_mac(access_host)
    })
}

#[derive(Debug)]
pub enum Message {
    Snapshot(Snapshot),
    Status(String),
}

pub fn start_monitor(settings: Settings, password: String, tx: Sender<Message>) -> Sender<()> {
    let (stop_tx, stop_rx) = mpsc::channel();
    thread::spawn(move || monitor_loop(settings, password, stop_rx, tx));
    stop_tx
}

fn monitor_loop(settings: Settings, password: String, stop_rx: Receiver<()>, tx: Sender<Message>) {
    let interval = Duration::from_secs(settings.poll_interval_seconds.max(MIN_POLL_SECONDS));
    loop {
        match fetch_snapshot(&settings.host, &settings.account_email, &password) {
            Ok(snapshot) => {
                let active_clients = snapshot.clients.iter().filter(|client| client.online).count();
                let active_nodes = snapshot.nodes.iter().filter(|node| node.online).count();
                let _ = tx.send(Message::Status(format!(
                    "Deco подключён · узлов в сети: {active_nodes} · активных клиентов: {active_clients}."
                )));
                if tx.send(Message::Snapshot(snapshot)).is_err() {
                    break;
                }
            }
            Err(error) => {
                let _ = tx.send(Message::Status(format!("Deco: {error}")));
            }
        }
        match stop_rx.recv_timeout(interval) {
            Ok(()) | Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {}
        }
    }
}

/// Connects locally and reads only device_list and client_list.
pub fn fetch_snapshot(host: &str, username: &str, password: &str) -> Result<Snapshot, String> {
    let router_ip = validate_private_host(host)?;
    if username.trim().is_empty() || password.is_empty() {
        return Err("укажите TP-Link account email и пароль.".into());
    }

    let client = reqwest::blocking::Client::builder()
        .danger_accept_invalid_certs(true)
        .cookie_store(true)
        .no_proxy()
        .timeout(REQUEST_TIMEOUT)
        .build()
        .map_err(|error| format!("не удалось создать HTTP-клиент: {error}"))?;

    let auth_raw = post_plain(&client, router_ip, "auth", &json!({"operation": "read"}))?;
    let keys_raw = post_plain(&client, router_ip, "keys", &json!({"operation": "read"}))?;
    let auth_result = extract_result(&auth_raw)?;
    let keys_result = extract_result(&keys_raw)?;
    let sign_key = public_key_from_pair(auth_result.get("key"), "ключ подписи")?;
    let password_key = public_key_from_pair(keys_result.get("password"), "ключ пароля")?;
    let sequence = auth_result
        .get("seq")
        .and_then(Value::as_u64)
        .ok_or_else(|| "Deco не вернул номер сеанса.".to_string())?;

    let mut rng = OsRng;
    let aes_key = rng.gen_range(1_000_000_000_000_000_u64..10_000_000_000_000_000_u64).to_string();
    let aes_iv = rng.gen_range(1_000_000_000_000_000_u64..10_000_000_000_000_000_u64).to_string();
    let session_hash = format!("{:x}", md5::compute(format!("{username}{password}").as_bytes()));
    let session = Session {
        sign_key,
        password_key,
        aes_key,
        aes_iv,
        session_hash,
        sequence,
        token: String::new(),
    };

    let encrypted_password = rsa_encrypt_blocks(&session.password_key, password.as_bytes())?;
    let login_payload = json!({
        "operation": "login",
        "params": { "password": encrypted_password }
    });
    let login_body = build_payload(&session, &login_payload)?;
    let login_url = format!("https://{router_ip}/cgi-bin/luci/;stok=/login?form=login");
    let login_raw = post_form(&client, &login_url, &login_body)?;
    let login_result = decrypt_response(&login_raw, &session)?;
    let token = login_result
        .get("stok")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "Deco отклонил локальный вход или не вернул session token.".to_string())?;

    let authenticated = Session { token: token.to_string(), ..session };
    let node_payload = request(
        &client, router_ip, &authenticated, "admin/device", "device_list",
        json!({"operation": "read"}),
    )?;
    let client_payload = request(
        &client, router_ip, &authenticated, "admin/client", "client_list",
        json!({"operation": "read", "params": {"device_mac": "default"}}),
    )?;

    let nodes = parse_nodes(&node_payload);
    let clients = parse_clients(&client_payload);
    if nodes.is_empty() {
        return Err("Deco ответил, но список mesh-узлов пуст: endpoint device_list может не поддерживаться этой прошивкой.".into());
    }

    Ok(Snapshot {
        captured_at: chrono::Utc::now().to_rfc3339(),
        main_deco_ip: router_ip.to_string(),
        nodes,
        clients,
    })
}

#[derive(Clone)]
struct Session {
    sign_key: RsaPublicKey,
    password_key: RsaPublicKey,
    aes_key: String,
    aes_iv: String,
    session_hash: String,
    sequence: u64,
    token: String,
}

/// Finds the operating system's current default IPv4 gateway.
/// This is only a candidate for the main Deco; AP-mode installations may
/// have a different upstream gateway and should be verified by the user.
pub fn discover_default_gateway() -> Result<Ipv4Addr, String> {
    #[cfg(windows)]
    let output = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$ErrorActionPreference = 'Stop'; Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Where-Object { $_.NextHop -and $_.NextHop -ne '0.0.0.0' } | Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1 -ExpandProperty NextHop",
        ])
        .output()
        .map_err(|error| format!("не удалось запросить шлюз Windows: {error}"))?;

    #[cfg(target_os = "linux")]
    let output = Command::new("ip")
        .args(["-4", "route", "show", "default"])
        .output()
        .map_err(|error| format!("не удалось запросить маршрут по умолчанию: {error}"))?;

    #[cfg(target_os = "macos")]
    let output = Command::new("route")
        .args(["-n", "get", "default"])
        .output()
        .map_err(|error| format!("не удалось запросить маршрут по умолчанию: {error}"))?;

    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    let output: std::process::Output =
        return Err("Автоматический поиск шлюза для этой ОС не поддерживается.".into());

    if !output.status.success() {
        return Err("Операционная система не смогла получить маршрут по умолчанию.".into());
    }

    let raw = String::from_utf8_lossy(&output.stdout);
    let gateway = parse_default_gateway(&raw)
        .ok_or_else(|| "В таблице маршрутов не найден IPv4-шлюз по умолчанию.".to_string())?;
    validate_private_host(&gateway.to_string())?;
    Ok(gateway)
}

fn parse_default_gateway(raw: &str) -> Option<Ipv4Addr> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some((_, value)) = trimmed.split_once("gateway:") {
            if let Ok(gateway) = value.trim().parse::<Ipv4Addr>() {
                return Some(gateway);
            }
        }

        let tokens = trimmed.split_whitespace().collect::<Vec<_>>();
        if let Some(index) = tokens.iter().position(|token| *token == "via") {
            if let Some(gateway) = tokens.get(index + 1).and_then(|value| value.parse().ok()) {
                return Some(gateway);
            }
        }

        if let Ok(gateway) = trimmed.parse::<Ipv4Addr>() {
            return Some(gateway);
        }
    }
    None
}

pub fn validate_private_host(host: &str) -> Result<Ipv4Addr, String> {
    let address: IpAddr = host.trim().parse().map_err(|_| {
        "адрес главного Deco должен быть локальным IPv4, например 192.168.68.1.".to_string()
    })?;
    let IpAddr::V4(ip) = address else {
        return Err("подключение Deco поддерживает только IPv4.".into());
    };
    if !ip.is_private() {
        return Err("из соображений безопасности разрешены только частные LAN-адреса Deco.".into());
    }
    Ok(ip)
}

fn post_plain(client: &reqwest::blocking::Client, host: Ipv4Addr, form: &str, payload: &Value) -> Result<Value, String> {
    let url = format!("https://{host}/cgi-bin/luci/;stok=/login?form={form}");
    let response = client.post(url).json(payload).send()
        .map_err(|error| format!("не удалось связаться с Deco: {error}"))?;
    let status = response.status();
    let body = response.text().map_err(|error| format!("не удалось прочитать ответ Deco: {error}"))?;
    if !status.is_success() {
        return Err(format!("Deco вернул HTTP {status}."));
    }
    serde_json::from_str(&body).map_err(|error| format!("неверный JSON от Deco: {error}"))
}

fn post_form(client: &reqwest::blocking::Client, url: &str, body: &str) -> Result<Value, String> {
    let response = client.post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body.to_string())
        .send().map_err(|error| format!("ошибка локального входа Deco: {error}"))?;
    let status = response.status();
    let body = response.text().map_err(|error| format!("не удалось прочитать ответ входа Deco: {error}"))?;
    if !status.is_success() {
        return Err(format!("Deco вернул HTTP {status} при входе."));
    }
    serde_json::from_str(&body).map_err(|error| format!("неверный ответ входа Deco: {error}"))
}

fn public_key_from_pair(value: Option<&Value>, label: &str) -> Result<RsaPublicKey, String> {
    let values = value.and_then(Value::as_array).ok_or_else(|| format!("Deco не вернул {label}."))?;
    let modulus = values.first().and_then(Value::as_str).ok_or_else(|| format!("у Deco повреждён {label}."))?;
    let exponent = values.get(1).and_then(Value::as_str).ok_or_else(|| format!("у Deco повреждён {label}."))?;
    let modulus = BigUint::parse_bytes(modulus.as_bytes(), 16).ok_or_else(|| format!("не удалось разобрать {label}."))?;
    let exponent = BigUint::parse_bytes(exponent.as_bytes(), 16).ok_or_else(|| format!("не удалось разобрать экспоненту {label}."))?;
    RsaPublicKey::new(modulus, exponent).map_err(|error| format!("не удалось создать {label}: {error}"))
}

fn rsa_encrypt_blocks(key: &RsaPublicKey, plaintext: &[u8]) -> Result<String, String> {
    let max_block = key.size().checked_sub(11).ok_or_else(|| "неверный размер RSA-ключа Deco.".to_string())?;
    let mut output = String::new();
    for chunk in plaintext.chunks(max_block) {
        let encrypted = key.encrypt(&mut OsRng, Pkcs1v15Encrypt, chunk)
            .map_err(|error| format!("ошибка RSA-шифрования для Deco: {error}"))?;
        for byte in encrypted {
            use std::fmt::Write as _;
            let _ = write!(output, "{byte:02x}");
        }
    }
    Ok(output)
}

fn encrypt_aes(key: &str, iv: &str, plaintext: &[u8]) -> Result<String, String> {
    let cipher = Aes128CbcEnc::new_from_slices(key.as_bytes(), iv.as_bytes())
        .map_err(|error| format!("ошибка создания AES-шифра Deco: {error}"))?;
    Ok(BASE64.encode(cipher.encrypt_padded_vec_mut::<Pkcs7>(plaintext)))
}

fn decrypt_aes(key: &str, iv: &str, ciphertext: &str) -> Result<Vec<u8>, String> {
    let decoded = BASE64.decode(ciphertext).map_err(|error| format!("неверный base64 в ответе Deco: {error}"))?;
    let cipher = Aes128CbcDec::new_from_slices(key.as_bytes(), iv.as_bytes())
        .map_err(|error| format!("ошибка создания AES-дешифратора Deco: {error}"))?;
    cipher.decrypt_padded_vec_mut::<Pkcs7>(&decoded)
        .map_err(|error| format!("не удалось расшифровать ответ Deco: {error}"))
}

fn build_payload(session: &Session, payload: &Value) -> Result<String, String> {
    let plaintext = serde_json::to_vec(payload).map_err(|error| format!("ошибка сериализации запроса Deco: {error}"))?;
    let data = encrypt_aes(&session.aes_key, &session.aes_iv, &plaintext)?;
    let signature_text = format!(
        "k={}&i={}&h={}&s={}",
        session.aes_key, session.aes_iv, session.session_hash,
        session.sequence.saturating_add(data.len() as u64)
    );
    let sign = rsa_encrypt_blocks(&session.sign_key, signature_text.as_bytes())?;
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.append_pair("sign", &sign);
    serializer.append_pair("data", &data);
    Ok(serializer.finish())
}

fn decrypt_response(raw: &Value, session: &Session) -> Result<Value, String> {
    if let Some(encrypted) = raw.get("data").and_then(Value::as_str) {
        let bytes = decrypt_aes(&session.aes_key, &session.aes_iv, encrypted)?;
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|error| format!("неверный зашифрованный JSON от Deco: {error}"))?;
        let code = value.get("error_code").and_then(Value::as_i64).unwrap_or(0);
        if code != 0 {
            let message = value.get("msg").and_then(Value::as_str).unwrap_or("ошибка Deco");
            return Err(format!("Deco error {code}: {message}"));
        }
        return Ok(value.get("result").cloned().unwrap_or(value));
    }
    let code = raw.get("error_code").and_then(Value::as_i64).unwrap_or(0);
    if code != 0 {
        let message = raw.get("msg").and_then(Value::as_str).unwrap_or("ошибка Deco");
        return Err(format!("Deco error {code}: {message}"));
    }
    Ok(raw.get("result").cloned().unwrap_or_else(|| raw.clone()))
}

fn extract_result(raw: &Value) -> Result<Value, String> {
    let code = raw.get("error_code").and_then(Value::as_i64).unwrap_or(0);
    if code != 0 {
        let message = raw.get("msg").and_then(Value::as_str).unwrap_or("ошибка авторизации");
        return Err(format!("Deco error {code}: {message}"));
    }
    raw.get("result").cloned().ok_or_else(|| "Deco вернул ответ без поля result.".into())
}

fn request(
    client: &reqwest::blocking::Client,
    host: Ipv4Addr,
    session: &Session,
    path: &str,
    form: &str,
    payload: Value,
) -> Result<Value, String> {
    let body = build_payload(session, &payload)?;
    let url = format!("https://{host}/cgi-bin/luci/;stok={}/{path}?form={form}", session.token);
    let response = client.post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body).send().map_err(|error| format!("ошибка запроса к Deco: {error}"))?;
    let status = response.status();
    let body = response.text().map_err(|error| format!("не удалось прочитать ответ Deco: {error}"))?;
    if !status.is_success() {
        return Err(format!("Deco вернул HTTP {status}."));
    }
    let raw: Value = serde_json::from_str(&body).map_err(|error| format!("неверный JSON от Deco: {error}"))?;
    decrypt_response(&raw, session)
}

fn collection<'a>(payload: &'a Value, key: &str) -> &'a [Value] {
    if let Some(items) = payload.as_array() {
        return items;
    }
    payload.get(key).and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[])
}

fn read_string(value: &Value, key: &str) -> String {
    value.get(key).and_then(Value::as_str).unwrap_or_default().trim().to_string()
}

fn decode_label(value: &Value, key: &str) -> String {
    let raw = read_string(value, key);
    if raw.is_empty() {
        return String::new();
    }
    let Ok(decoded) = BASE64.decode(&raw) else { return raw; };
    let Ok(decoded) = String::from_utf8(decoded) else { return raw; };
    if decoded.trim().is_empty() || decoded.chars().any(char::is_control) { raw } else { decoded.trim().to_string() }
}

fn parse_nodes(payload: &Value) -> Vec<DecoNode> {
    collection(payload, "device_list").iter().filter_map(|node| {
        let mac_address = normalize_mac(&read_string(node, "mac"));
        if mac_address.is_empty() {
            return None;
        }
        let custom_name = decode_label(node, "custom_nickname");
        let preset_name = read_string(node, "nickname");
        let name = if custom_name.is_empty() {
            if preset_name.is_empty() || preset_name.eq_ignore_ascii_case("custom") {
                format!("Deco {}", &mac_address)
            } else {
                preset_name.replace('_', " ")
            }
        } else { custom_name };
        Some(DecoNode {
            device_id: optional_string(node, "device_id"),
            mac_address,
            name,
            ip_address: read_string(node, "device_ip"),
            model: read_string(node, "device_model"),
            hardware_version: read_string(node, "hardware_ver"),
            firmware_version: read_string(node, "software_ver"),
            role: read_string(node, "role"),
            online: read_string(node, "inet_status").eq_ignore_ascii_case("online")
                || node.get("inet_status").and_then(Value::as_bool).unwrap_or(false),
            parent_device_id: optional_string(node, "parent_device_id"),
        })
    }).collect()
}

fn parse_clients(payload: &Value) -> Vec<DecoClient> {
    collection(payload, "client_list").iter().filter_map(|client| {
        let mac_address = normalize_mac(&read_string(client, "mac"));
        let ip_address = read_string(client, "ip");
        if mac_address.is_empty() || ip_address.parse::<IpAddr>().is_err() {
            return None;
        }
        Some(DecoClient {
            mac_address,
            ip_address,
            name: decode_label(client, "name"),
            online: read_bool(client, "online"),
            access_host: optional_string(client, "access_host"),
            wire_type: read_string(client, "wire_type"),
            connection_type: read_string(client, "connection_type"),
            client_type: read_string(client, "client_type"),
            user_set_name: ["usr_set", "name_usrset", "user_set_name_type"]
                .iter()
                .any(|key| read_bool(client, key)),
        })
    }).collect()
}

fn read_bool(value: &Value, key: &str) -> bool {
    match value.get(key) {
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_i64().is_some_and(|value| value != 0),
        Some(Value::String(text)) => matches!(
            text.trim().to_ascii_lowercase().as_str(),
            "true" | "1" | "yes" | "on"
        ),
        _ => false,
    }
}

fn optional_string(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).map(str::trim)
        .filter(|value| !value.is_empty()).map(str::to_string)
}

pub fn normalize_mac(value: &str) -> String {
    let normalized = value.chars()
        .filter(|character| character.is_ascii_hexdigit())
        .map(|character| character.to_ascii_uppercase()).collect::<String>();
    if normalized.len() != 12 {
        return String::new();
    }
    normalized.as_bytes().chunks(2)
        .map(|pair| std::str::from_utf8(pair).unwrap_or_default())
        .collect::<Vec<_>>().join(":")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_default_gateway_from_windows_powershell_output() {
        assert_eq!(
            parse_default_gateway("192.168.68.1"),
            Some("192.168.68.1".parse().unwrap())
        );
    }

    #[test]
    fn parses_default_gateway_from_linux_route_output() {
        assert_eq!(
            parse_default_gateway("default via 192.168.1.1 dev eth0 proto dhcp metric 100"),
            Some("192.168.1.1".parse().unwrap())
        );
    }

    #[test]
    fn parses_default_gateway_from_macos_route_output() {
        assert_eq!(
            parse_default_gateway("gateway: 10.0.0.1"),
            Some("10.0.0.1".parse().unwrap())
        );
    }

    #[test]
    fn rejects_routes_without_a_gateway() {
        assert_eq!(parse_default_gateway("default dev eth0 scope link"), None);
    }

    #[test]
    fn only_private_ipv4_addresses_are_accepted() {
        assert_eq!(validate_private_host("192.168.68.1").unwrap(), Ipv4Addr::new(192, 168, 68, 1));
        assert!(validate_private_host("8.8.8.8").is_err());
        assert!(validate_private_host("https://192.168.68.1").is_err());
        assert!(validate_private_host("2001:db8::1").is_err());
    }

    #[test]
    fn normalizes_mac_addresses() {
        assert_eq!(normalize_mac("aa-bb-cc-dd-ee-ff"), "AA:BB:CC:DD:EE:FF");
        assert_eq!(normalize_mac("AABBCCDDEEFF"), "AA:BB:CC:DD:EE:FF");
        assert!(normalize_mac("not-a-mac").is_empty());
    }

    #[test]
    fn parses_mesh_client_node_mapping_fields() {
        let nodes = json!({"device_list": [{
            "device_id": "node-2", "mac": "AA-BB-CC-DD-EE-02", "device_ip": "192.168.68.2",
            "device_model": "Deco X10", "hardware_ver": "1.0", "software_ver": "1.4.0",
            "role": "slave", "nickname": "bedroom", "inet_status": "online",
            "parent_device_id": "node-main"
        }]});
        let clients = json!({"client_list": [{
            "mac": "00-11-22-33-44-55", "ip": "192.168.68.44",
            "name": BASE64.encode("OFFICE-PC"), "online": true, "access_host": "node-2",
            "wire_type": "wireless", "connection_type": "band5", "client_type": "pc", "name_usrset": false
        }]});
        let parsed_nodes = parse_nodes(&nodes);
        let parsed_clients = parse_clients(&clients);
        assert_eq!(parsed_nodes[0].device_id.as_deref(), Some("node-2"));
        assert_eq!(parsed_nodes[0].name, "bedroom");
        assert_eq!(parsed_nodes[0].model, "Deco X10");
        assert_eq!(parsed_clients[0].name, "OFFICE-PC");
        assert_eq!(parsed_clients[0].access_host.as_deref(), Some("node-2"));
        assert!(!parsed_clients[0].user_set_name);
    }

    #[test]
    fn matches_deco_mesh_client_to_node_by_device_id_or_mac() {
        let node = DecoNode {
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
        };
        let by_id = DecoClient {
            mac_address: "00:11:22:33:44:55".into(),
            ip_address: "192.168.68.44".into(),
            name: "OFFICE-PC".into(),
            online: true,
            access_host: Some("node-2".into()),
            wire_type: "wireless".into(),
            connection_type: "band5".into(),
            client_type: "pc".into(),
            user_set_name: false,
        };
        let by_mac = DecoClient {
            access_host: Some("aa-bb-cc-dd-ee-02".into()),
            ..by_id.clone()
        };
        let missing = DecoClient {
            access_host: None,
            ..by_id.clone()
        };

        assert!(client_attached_to_node(&by_id, &node));
        assert!(client_attached_to_node(&by_mac, &node));
        assert!(!client_attached_to_node(&missing, &node));
    }

    #[test]
    fn recognizes_all_known_deco_user_rename_flags() {
        for flag in ["usr_set", "name_usrset", "user_set_name_type"] {
            let mut client = serde_json::Map::new();
            client.insert("mac".into(), json!("00-11-22-33-44-55"));
            client.insert("ip".into(), json!("192.168.68.44"));
            client.insert("name".into(), json!(BASE64.encode("Work PC")));
            client.insert("online".into(), json!(true));
            client.insert("access_host".into(), json!("node-main"));
            client.insert("wire_type".into(), json!("wireless"));
            client.insert(flag.into(), json!(true));
            let payload = json!({"client_list": [Value::Object(client)]});
            let parsed = parse_clients(&payload);
            assert_eq!(parsed.len(), 1);
            assert!(parsed[0].user_set_name, "flag {flag} should mark a user alias");
        }

        let numeric_payload = json!({
            "client_list": [{
                "mac": "00-11-22-33-44-55",
                "ip": "192.168.68.44",
                "name": BASE64.encode("Work PC"),
                "online": 1,
                "usr_set": 1
            }]
        });
        let parsed = parse_clients(&numeric_payload);
        assert!(parsed[0].user_set_name);
        assert!(parsed[0].online);
    }

    #[test]
    fn user_renamed_deco_client_is_not_mistaken_for_a_windows_hostname() {
        let clients = json!({"client_list": [{
            "mac": "00-11-22-33-44-55", "ip": "192.168.68.44",
            "name": BASE64.encode("Accounting PC"), "online": true, "access_host": "node-2",
            "wire_type": "wired", "connection_type": "wired", "client_type": "pc", "name_usrset": true
        }]});
        let parsed = parse_clients(&clients);
        assert!(parsed[0].user_set_name);
        assert_eq!(parsed[0].name, "Accounting PC");
    }
}

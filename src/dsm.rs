//! Клиент Synology DSM Web API для получения состояния хранилища и SMART.
//!
//! SID и пароль не сериализуются и не выводятся в лог. Клиент завершает
//! собственную DSM-сессию при уничтожении.

use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::HashMap, time::Duration};
use url::Url;

const API_PATH: &str = "/webapi/entry.cgi";

#[derive(Debug, Clone)]
pub struct DsmConfig {
    pub base_url: String,
    pub username: String,
    pub password: String,
    pub timeout: Duration,
    pub accept_invalid_certificate: bool,
}

impl DsmConfig {
    pub fn new(
        base_url: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            base_url: base_url.into(),
            username: username.into(),
            password: password.into(),
            timeout: Duration::from_secs(15),
            accept_invalid_certificate: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct SmartAttribute {
    #[serde(deserialize_with = "string_from_value")]
    pub id: String,
    pub name: String,
    #[serde(default, deserialize_with = "string_from_value")]
    pub current: String,
    #[serde(default, deserialize_with = "string_from_value")]
    pub worst: String,
    #[serde(default, deserialize_with = "string_from_value")]
    pub threshold: String,
    #[serde(default, deserialize_with = "string_from_value")]
    pub raw: String,
    #[serde(default)]
    pub status: String,
}

fn string_from_value<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Value::deserialize(deserializer)?;
    Ok(match value {
        Value::String(value) => value,
        Value::Number(value) => value.to_string(),
        Value::Null => String::new(),
        other => other.to_string(),
    })
}

#[derive(Debug, Clone, Deserialize)]
struct ApiError {
    code: i64,
}

#[derive(Debug, Clone, Deserialize)]
struct ApiEnvelope {
    success: bool,
    #[serde(default)]
    data: Value,
    error: Option<ApiError>,
}

pub struct DsmClient {
    http: Client,
    endpoint: Url,
    sid: String,
    syno_token: Option<String>,
}

impl DsmClient {
    pub fn connect(config: &DsmConfig) -> Result<Self, String> {
        let mut endpoint = Url::parse(&config.base_url)
            .map_err(|_| "Некорректный адрес DSM. Укажите URL вида https://nas:5001".to_string())?;
        if !matches!(endpoint.scheme(), "http" | "https") || endpoint.host_str().is_none() {
            return Err(
                "Адрес DSM должен использовать HTTP или HTTPS и содержать имя узла.".into(),
            );
        }
        endpoint.set_path(API_PATH);
        endpoint.set_query(None);
        endpoint.set_fragment(None);

        let http = Client::builder()
            .timeout(config.timeout)
            .danger_accept_invalid_certs(config.accept_invalid_certificate)
            .build()
            .map_err(|error| format!("Не удалось создать HTTP-клиент DSM: {error}"))?;

        let mut login = HashMap::new();
        login.insert("api", "SYNO.API.Auth");
        login.insert("version", "7");
        login.insert("method", "login");
        login.insert("account", config.username.as_str());
        login.insert("passwd", config.password.as_str());
        login.insert("session", "SynoGuard");
        login.insert("format", "sid");

        let response = http
            .post(endpoint.clone())
            .form(&login)
            .send()
            .map_err(|error| format!("Не удалось подключиться к DSM: {error}"))?;
        let envelope: ApiEnvelope = response
            .error_for_status()
            .map_err(|error| format!("DSM отклонила запрос авторизации: {error}"))?
            .json()
            .map_err(|error| format!("DSM вернула некорректный ответ авторизации: {error}"))?;

        if !envelope.success {
            return Err(api_error_message(envelope.error.map(|error| error.code)));
        }
        let sid = envelope
            .data
            .get("sid")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| "DSM подтвердила вход, но не вернула SID.".to_string())?
            .to_string();
        let syno_token = envelope
            .data
            .get("synotoken")
            .and_then(Value::as_str)
            .map(str::to_string);

        Ok(Self {
            http,
            endpoint,
            sid,
            syno_token,
        })
    }

    fn request(
        &self,
        api: &str,
        version: u8,
        method: &str,
        params: &[(&str, &str)],
    ) -> Result<Value, String> {
        let version = version.to_string();
        let mut form = vec![
            ("api", api),
            ("version", version.as_str()),
            ("method", method),
            ("_sid", self.sid.as_str()),
        ];
        if let Some(token) = self.syno_token.as_deref() {
            form.push(("SynoToken", token));
        }
        form.extend_from_slice(params);

        let response = self
            .http
            .post(self.endpoint.clone())
            .form(&form)
            .send()
            .map_err(|error| format!("Ошибка запроса {api}/{method}: {error}"))?;
        let envelope: ApiEnvelope = response
            .error_for_status()
            .map_err(|error| format!("DSM вернула HTTP-ошибку для {api}/{method}: {error}"))?
            .json()
            .map_err(|error| format!("Не удалось прочитать ответ {api}/{method}: {error}"))?;

        if !envelope.success {
            return Err(api_error_message(envelope.error.map(|error| error.code)));
        }
        Ok(envelope.data)
    }

    /// Возвращает полный снимок Storage Manager без потери неизвестных полей DSM.
    pub fn load_storage_info(&self) -> Result<Value, String> {
        self.request("SYNO.Storage.CGI.Storage", 1, "load_info", &[])
    }

    /// Получает атрибуты SMART для диска. DSM требует полный путь, например /dev/sata1.
    pub fn get_smart_info(&self, device_path: &str) -> Result<Vec<SmartAttribute>, String> {
        Self::validate_smart_path(device_path)?;
        let data = self.request(
            "SYNO.Storage.CGI.Smart",
            1,
            "get_smart_info",
            &[("device", device_path)],
        )?;
        let attributes = data
            .get("smartInfo")
            .and_then(Value::as_array)
            .ok_or_else(|| "DSM не вернула массив data.smartInfo.".to_string())?;
        attributes
            .iter()
            .cloned()
            .map(|item| {
                serde_json::from_value(item)
                    .map_err(|error| format!("Не удалось разобрать SMART-атрибут: {error}"))
            })
            .collect()
    }

    fn validate_smart_path(path: &str) -> Result<(), String> {
        if path.starts_with("/dev/") && !path.contains("..") {
            Ok(())
        } else {
            Err("Для SMART нужен полный путь устройства вида /dev/sata1.".into())
        }
    }
}

impl Drop for DsmClient {
    fn drop(&mut self) {
        let form = [
            ("api", "SYNO.API.Auth"),
            ("version", "7"),
            ("method", "logout"),
            ("session", "SynoGuard"),
            ("_sid", self.sid.as_str()),
        ];
        // Ошибка logout не должна мешать завершению приложения и не логируется,
        // чтобы случайно не раскрыть детали сессии.
        let _ = self.http.post(self.endpoint.clone()).form(&form).send();
    }
}

fn api_error_message(code: Option<i64>) -> String {
    match code {
        Some(119) => "DSM завершила или не приняла сессию. Выполните повторное подключение.".into(),
        Some(117) => {
            "DSM не распознала путь диска. Используйте полный путь, например /dev/sata1.".into()
        }
        Some(code) => format!("DSM вернула ошибку API (код {code})."),
        None => "DSM вернула ошибку API без кода.".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_smart_attributes_returned_by_dsm() {
        let payload = r#"{
            "id":"5","name":"Reallocated_Sector_Ct","current":"200",
            "worst":"200","threshold":"140","raw":"0","status":"OK"
        }"#;
        let attribute: SmartAttribute = serde_json::from_str(payload).unwrap();
        assert_eq!(attribute.id, "5");
        assert_eq!(attribute.raw, "0");
        assert_eq!(attribute.status, "OK");
    }

    #[test]
    fn accepts_numeric_smart_values_too() {
        let payload = r#"{
            "id":194,"name":"Temperature_Celsius","current":119,
            "worst":106,"threshold":0,"raw":28,"status":"OK"
        }"#;
        let attribute: SmartAttribute = serde_json::from_str(payload).unwrap();
        assert_eq!(attribute.id, "194");
        assert_eq!(attribute.raw, "28");
    }

    #[test]
    fn rejects_short_or_unsafe_smart_paths() {
        assert!(DsmClient::validate_smart_path("sata1").is_err());
        assert!(DsmClient::validate_smart_path("/dev/../sda").is_err());
        assert!(DsmClient::validate_smart_path("/dev/sata1").is_ok());
    }
}

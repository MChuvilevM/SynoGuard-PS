//! Связь SynoGuard с BSL-модулем, работающим внутри 1С:Предприятия.
 //!
 //! Этот модуль не интерпретирует BSL самостоятельно. Он вызывает опубликованный
 //! HTTP-сервис конфигурации 1С, где выполняется код платформой 1С.

use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Параметры подключения к HTTP-сервису 1С.
///
/// Токен передаётся отдельно и не должен сохраняться в synoguard.json.
#[derive(Debug, Clone)]
pub struct BslClientConfig {
    pub endpoint: String,
    pub bearer_token: Option<String>,
    pub timeout: Duration,
}

impl BslClientConfig {
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            bearer_token: None,
            timeout: Duration::from_secs(15),
        }
    }
}

/// Команда, которую BSL-шлюз должен явно разрешить на стороне 1С.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BslCommand {
    Ping,
    GetPlatformInfo,
    RunScenario { name: String, parameters: serde_json::Value },
}

#[derive(Debug, Clone, Serialize)]
struct BslRequest {
    schema_version: u32,
    command: BslCommand,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct BslResponse {
    pub schema_version: u32,
    pub success: bool,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub data: serde_json::Value,
}

/// Клиент HTTP-шлюза BSL для 1С:Предприятия.
pub struct BslClient {
    config: BslClientConfig,
    http: Client,
}

impl BslClient {
    pub fn new(config: BslClientConfig) -> Result<Self, String> {
        if !config.endpoint.starts_with("http://")
            && !config.endpoint.starts_with("https://")
        {
            return Err("Адрес BSL-шлюза должен начинаться с http:// или https://".into());
        }

        let http = Client::builder()
            .timeout(config.timeout)
            .build()
            .map_err(|error| format!("Не удалось создать HTTP-клиент: {error}"))?;

        Ok(Self { config, http })
    }

    /// Отправляет разрешённую команду в 1С и возвращает ответ BSL-модуля.
    pub fn execute(&self, command: BslCommand) -> Result<BslResponse, String> {
        let request = BslRequest {
            schema_version: 1,
            command,
        };

        let mut builder = self.http.post(&self.config.endpoint).json(&request);
        if let Some(token) = self.config.bearer_token.as_deref() {
            builder = builder.bearer_auth(token);
        }

        let response = builder
            .send()
            .map_err(|error| format!("Не удалось связаться с 1С: {error}"))?;

        let status = response.status();
        if !status.is_success() {
            return Err(format!("BSL-шлюз 1С вернул HTTP {status}"));
        }

        let payload: BslResponse = response
            .json()
            .map_err(|error| format!("1С вернула ответ в неизвестном формате: {error}"))?;

        if payload.schema_version != 1 {
            return Err(format!(
                "Версия протокола BSL не поддерживается: {}",
                payload.schema_version
            ));
        }

        Ok(payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_http_endpoint() {
        let config = BslClientConfig::new("COM:1C");
        assert!(BslClient::new(config).is_err());
    }

    #[test]
    fn accepts_http_endpoint() {
        let config = BslClientConfig::new("http://127.0.0.1/synoguard/bsl");
        assert!(BslClient::new(config).is_ok());
    }

    #[test]
    fn command_uses_versioned_json_contract() {
        let request = BslRequest {
            schema_version: 1,
            command: BslCommand::Ping,
        };
        let json = serde_json::to_value(request).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["command"], "ping");
    }

    #[test]
    fn response_deserializes() {
        let response: BslResponse = serde_json::from_str(
            r#"{"schema_version":1,"success":true,"message":"BSL выполнен","data":{"platform":"8.3.27"}}"#,
        )
        .unwrap();
        assert!(response.success);
        assert_eq!(response.data["platform"], "8.3.27");
    }
}

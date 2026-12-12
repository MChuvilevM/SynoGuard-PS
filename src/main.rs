use serde::Deserialize;
use std::{collections::HashSet, net::IpAddr, path::Path, time::Duration};
use tokio::{process::Command, task::JoinSet, time};
use tracing::{error, info, warn};

#[derive(Debug, Clone, Deserialize)]
struct Config {
    #[serde(default = "default_interval")]
    interval_seconds: u64,
    #[serde(default = "default_timeout")]
    timeout_seconds: u64,
    nodes: Vec<Node>,
}

#[derive(Debug, Clone, Deserialize)]
struct Node {
    name: String,
    address: String,
}

#[derive(Debug, PartialEq, Eq)]
enum NodeStatus {
    Online,
    Offline,
    Error(String),
}

fn default_interval() -> u64 { 5 }
fn default_timeout() -> u64 { 2 }

impl Config {
    fn load(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let raw = std::fs::read_to_string(path)?;
        let config: Self = serde_json::from_str(&raw)?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), String> {
        if self.interval_seconds == 0 {
            return Err("interval_seconds must be greater than zero".into());
        }
        if self.timeout_seconds == 0 {
            return Err("timeout_seconds must be greater than zero".into());
        }
        if self.nodes.is_empty() {
            return Err("at least one node must be configured".into());
        }

        let mut addresses = HashSet::new();
        for node in &self.nodes {
            if node.name.trim().is_empty() {
                return Err("node names must not be empty".into());
            }
            let address: IpAddr = node.address.parse()
                .map_err(|_| format!("'{}' is not a valid IP address", node.address))?;
            if !addresses.insert(address) {
                return Err(format!("duplicate node address: {address}"));
            }
        }
        Ok(())
    }
}

async fn check_node(node: Node, timeout: Duration) -> (Node, NodeStatus) {
    let mut command = Command::new("ping");

    #[cfg(target_os = "windows")]
    command.args(["-n", "1", "-w", &timeout.as_millis().to_string()]);
    #[cfg(not(target_os = "windows"))]
    command.args(["-c", "1", "-W", &timeout.as_secs().max(1).to_string()]);

    let result = time::timeout(timeout + Duration::from_secs(1), command.arg(&node.address).output()).await;

    let status = match result {
        Ok(Ok(output)) if output.status.success() => NodeStatus::Online,
        Ok(Ok(_)) => NodeStatus::Offline,
        Ok(Err(err)) => NodeStatus::Error(err.to_string()),
        Err(_) => NodeStatus::Offline,
    };
    (node, status)
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter("synoguard=info")
        .with_target(false)
        .init();

    let path = std::env::args().nth(1).unwrap_or_else(|| "synoguard.json".into());
    let config = match Config::load(Path::new(&path)) {
        Ok(config) => config,
        Err(err) => {
            error!("Cannot load configuration '{}': {}", path, err);
            error!("Copy config.example.json to synoguard.json and adjust the addresses.");
            std::process::exit(2);
        }
    };

    info!("SynoGuard Rust v{} started; monitoring {} node(s).", env!("CARGO_PKG_VERSION"), config.nodes.len());
    let mut ticker = time::interval(Duration::from_secs(config.interval_seconds));

    loop {
        ticker.tick().await;
        let started = time::Instant::now();
        let mut checks = JoinSet::new();

        for node in config.nodes.clone() {
            let timeout = Duration::from_secs(config.timeout_seconds);
            checks.spawn(check_node(node, timeout));
        }

        while let Some(result) = checks.join_next().await {
            match result {
                Ok((node, NodeStatus::Online)) => info!("{} ({}) is ONLINE", node.name, node.address),
                Ok((node, NodeStatus::Offline)) => warn!("{} ({}) is OFFLINE", node.name, node.address),
                Ok((node, NodeStatus::Error(message))) => error!("{} ({}): {}", node.name, node.address, message),
                Err(err) => error!("Monitoring task failed: {}", err),
            }
        }
        info!("Check cycle completed in {} ms", started.elapsed().as_millis());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_config() -> Config {
        Config {
            interval_seconds: 5,
            timeout_seconds: 2,
            nodes: vec![Node { name: "NAS".into(), address: "192.168.1.10".into() }],
        }
    }

    #[test]
    fn accepts_valid_configuration() {
        assert!(valid_config().validate().is_ok());
    }

    #[test]
    fn rejects_zero_interval() {
        let mut config = valid_config();
        config.interval_seconds = 0;
        assert!(config.validate().unwrap_err().contains("interval_seconds"));
    }

    #[test]
    fn rejects_invalid_ip_address() {
        let mut config = valid_config();
        config.nodes[0].address = "nas.local".into();
        assert!(config.validate().unwrap_err().contains("valid IP"));
    }

    #[test]
    fn rejects_duplicate_addresses() {
        let mut config = valid_config();
        config.nodes.push(Node { name: "Second NAS".into(), address: "192.168.1.10".into() });
        assert!(config.validate().unwrap_err().contains("duplicate"));
    }
}

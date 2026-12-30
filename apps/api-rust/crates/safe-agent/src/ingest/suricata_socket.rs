use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// Sidecar control client for Suricata 8 over Unix Domain Socket (`suricatasc` protocol).
/// Runs strictly out-of-process (GPLv2 isolation boundary).
pub struct SuricataSocketClient {
    socket_path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuricataCommandReply {
    #[serde(rename = "return")]
    pub status: String,
    pub message: Option<Value>,
}

impl SuricataSocketClient {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn build_dataset_add_payload(dataset: &str, value: &str, value_type: &str) -> Value {
        json!({
            "command": "dataset-add",
            "arguments": {
                "setname": dataset,
                "type": value_type,
                "data": value
            }
        })
    }

    #[cfg(unix)]
    pub async fn send_command(&self, payload: Value) -> Result<SuricataCommandReply, String> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixStream;

        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .map_err(|e| format!("Suricata socket connect failed: {e}"))?;

        // Suricata Unix socket handshake expects version negotiation first.
        stream
            .write_all(b"{\"version\":\"0.2\"}\n")
            .await
            .map_err(|e| format!("Handshake write failed: {e}"))?;

        let mut reader = BufReader::new(&mut stream);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .await
            .map_err(|e| format!("Handshake read failed: {e}"))?;

        let body = format!("{}\n", payload);
        stream
            .write_all(body.as_bytes())
            .await
            .map_err(|e| format!("Command write failed: {e}"))?;

        let mut reader = BufReader::new(&mut stream);
        line.clear();
        reader
            .read_line(&mut line)
            .await
            .map_err(|e| format!("Command read failed: {e}"))?;

        serde_json::from_str::<SuricataCommandReply>(&line)
            .map_err(|e| format!("Invalid Suricata reply: {e}"))
    }

    #[cfg(not(unix))]
    pub async fn send_command(&self, _payload: Value) -> Result<SuricataCommandReply, String> {
        Err("Suricata Unix socket sidecar is only supported on Unix hosts".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_suricata_dataset_add_command() {
        let cmd = SuricataSocketClient::build_dataset_add_payload(
            "safe-blocked-ips",
            "198.51.100.77",
            "ip",
        );
        assert_eq!(cmd["command"], "dataset-add");
        assert_eq!(cmd["arguments"]["setname"], "safe-blocked-ips");
        assert_eq!(cmd["arguments"]["data"], "198.51.100.77");
    }
}

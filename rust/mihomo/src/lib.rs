//! mihomo binary discovery, version parsing, and control API client.

use std::{
    fs,
    io::{self, Read, Write},
    net::{TcpStream, ToSocketAddrs},
    os::unix::{fs::PermissionsExt, net::UnixStream},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

pub mod config;
pub mod deploy;
pub mod subscription;
pub mod supervisor;
pub use config::{generate_yaml, write_config, MihomoState};
pub use deploy::{apply_config, ApplyError, ApplyOutcome};
pub use subscription::{download, subscriptions_dir, Subscription};
pub use supervisor::{run as run_supervisor, Receipt, SupervisorConfig};

use serde::{Deserialize, Serialize};

/// Error returned when mihomo binary cannot be found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MihomoNotFound;

impl std::fmt::Display for MihomoNotFound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "mihomo binary not found in PATH or Entware directories")
    }
}

impl std::error::Error for MihomoNotFound {}

/// mihomo version information.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Version {
    pub version: String,
    pub meta: String,
}

impl Version {
    /// Parse version from the first line of `mihomo -v` output.
    /// Expected format: "Mihomo Meta v1.19.x ..."
    pub fn parse_from_output(output: &str) -> Option<Self> {
        let first_line = output.lines().next()?.trim();
        // Expected: "Mihomo Meta v1.19.x ..."
        if let Some(rest) = first_line.strip_prefix("Mihomo Meta v") {
            let version = rest.split_whitespace().next()?.to_string();
            return Some(Self {
                version,
                meta: first_line.to_string(),
            });
        }
        None
    }
}

/// Control API response for /version endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlVersion {
    pub version: String,
}

/// mihomo binary location and metadata.
#[derive(Debug, Clone)]
pub struct Binary {
    pub path: PathBuf,
    pub version: Version,
}

impl Binary {
    /// Search for mihomo binary in PATH and Entware directories.
    /// Order: `mihomo` in PATH, then `mihomo-rs` in PATH, then Entware paths.
    pub fn discover() -> Result<Self, MihomoNotFound> {
        // First: mihomo in PATH
        if let Ok(path) = which("mihomo") {
            let version = Self::get_version(&path)?;
            return Ok(Self { path, version });
        }

        // Second: mihomo-rs in PATH
        if let Ok(path) = which("mihomo-rs") {
            let version = Self::get_version(&path)?;
            return Ok(Self { path, version });
        }

        // Third: Entware paths
        for dir in ["/opt/sbin", "/opt/bin"] {
            for name in ["mihomo", "mihomo-rs"] {
                let path = Path::new(dir).join(name);
                if path.exists() {
                    let version = Self::get_version(&path)?;
                    return Ok(Self { path, version });
                }
            }
        }

        Err(MihomoNotFound)
    }

    fn get_version(path: &Path) -> Result<Version, MihomoNotFound> {
        let output = Command::new(path)
            .arg("-v")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|_| MihomoNotFound)?;

        if !output.status.success() {
            return Err(MihomoNotFound);
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        Version::parse_from_output(&stdout).ok_or(MihomoNotFound)
    }
}

/// Control API transport.
#[derive(Debug, Clone)]
enum Transport {
    Tcp { host: String, port: u16 },
    Unix { path: PathBuf },
}

/// Control API client for mihomo (TCP and Unix socket).
#[derive(Debug)]
pub struct ControlClient {
    transport: Transport,
}

impl ControlClient {
    /// Create a new control client from external-controller address.
    /// Supports `127.0.0.1:<port>` or `unix:///path/to/socket`.
    pub fn new(controller: &str) -> Result<Self, io::Error> {
        let transport = if let Some(path) = controller.strip_prefix("unix://") {
            Transport::Unix {
                path: PathBuf::from(path),
            }
        } else if let Some((host, port_str)) = controller.split_once(':') {
            let port = port_str
                .parse()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid port"))?;
            Transport::Tcp {
                host: host.to_string(),
                port,
            }
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid controller address",
            ));
        };

        Ok(Self { transport })
    }

    /// Query the /version endpoint.
    pub fn version(&self) -> Result<ControlVersion, io::Error> {
        let (status, body) = self.request("GET", "/version", "")?;
        if !(200..300).contains(&status) {
            return Err(io::Error::other(format!("control API HTTP {status}")));
        }
        serde_json::from_str(&body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// Reload config from `config_path` via `PUT /configs?force=true`.
    pub fn reload(&self, config_path: &Path) -> Result<(), io::Error> {
        let body = serde_json::json!({ "path": config_path.to_string_lossy() }).to_string();
        let (status, response) = self.request("PUT", "/configs?force=true", &body)?;
        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "control API HTTP {status}: {}",
                response.chars().take(200).collect::<String>()
            )))
        }
    }

    fn request(&self, method: &str, path: &str, body: &str) -> Result<(u16, String), io::Error> {
        match &self.transport {
            Transport::Tcp { host, port } => {
                let addr = (host.as_str(), *port)
                    .to_socket_addrs()?
                    .next()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no address"))?;
                let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
                stream.set_read_timeout(Some(Duration::from_secs(5)))?;
                stream.set_write_timeout(Some(Duration::from_secs(5)))?;
                Self::round_trip(stream, host, method, path, body)
            }
            Transport::Unix { path: socket } => {
                let stream = UnixStream::connect(socket)?;
                stream.set_read_timeout(Some(Duration::from_secs(5)))?;
                stream.set_write_timeout(Some(Duration::from_secs(5)))?;
                Self::round_trip(stream, "localhost", method, path, body)
            }
        }
    }

    fn round_trip<S: Read + Write>(
        mut stream: S,
        host: &str,
        method: &str,
        path: &str,
        body: &str,
    ) -> Result<(u16, String), io::Error> {
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes())?;
        let mut response = String::new();
        stream.read_to_string(&mut response)?;
        let status_line = response.lines().next().unwrap_or("");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP response"))?;
        let body = response
            .find("\r\n\r\n")
            .map(|i| response[i + 4..].trim().to_string())
            .unwrap_or_default();
        Ok((status, body))
    }

    #[cfg(test)]
    fn extract_json_body(response: &str) -> Result<String, io::Error> {
        // Simple HTTP response parsing: find the body after headers
        if let Some(body_start) = response.find("\r\n\r\n") {
            let body = &response[body_start + 4..];
            // Trim any trailing whitespace
            return Ok(body.trim().to_string());
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid HTTP response",
        ))
    }
}

/// Check if a process with given PID is running.
/// Uses `/proc/<pid>/stat` on Linux, not pgrep.
pub fn is_process_running(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}/stat")).exists()
}

fn which(name: &str) -> Result<PathBuf, io::Error> {
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(':') {
            let full = Path::new(dir).join(name);
            if full.exists()
                && fs::metadata(&full)
                    .map(|m| m.permissions().mode() & 0o111 != 0)
                    .unwrap_or(false)
            {
                return Ok(full);
            }
        }
    }
    Err(io::Error::new(io::ErrorKind::NotFound, "not found"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn test_version_parse_valid() {
        let output = "Mihomo Meta v1.19.0-abc123 linux/amd64 go1.21.5";
        let version = Version::parse_from_output(output).expect("should parse");
        assert_eq!(version.version, "1.19.0-abc123");
        assert_eq!(version.meta, output.trim());
    }

    #[test]
    fn test_version_parse_valid_short() {
        let output = "Mihomo Meta v1.18.2";
        let version = Version::parse_from_output(output).expect("should parse");
        assert_eq!(version.version, "1.18.2");
    }

    #[test]
    fn test_version_parse_invalid_prefix() {
        let output = "mihomo v1.19.0";
        assert!(Version::parse_from_output(output).is_none());
    }

    #[test]
    fn test_version_parse_empty() {
        assert!(Version::parse_from_output("").is_none());
    }

    #[test]
    fn test_version_parse_multiline() {
        let output = "Mihomo Meta v1.19.0-alpha\nBuild: 2024-01-01\nCommit: abc123";
        let version = Version::parse_from_output(output).expect("should parse");
        assert_eq!(version.version, "1.19.0-alpha");
    }

    #[test]
    fn test_binary_discover_error_type() {
        // Verify error type is MihomoNotFound, not Option
        let result = Binary::discover();
        if let Err(e) = result {
            assert!(matches!(e, MihomoNotFound));
        }
    }

    #[test]
    fn test_is_process_running_false() {
        // PID 999999 should not exist
        assert!(!is_process_running(999999));
    }

    #[test]
    fn test_control_version_deserialize() {
        let json = r#"{"version":"1.19.0"}"#;
        let v: ControlVersion = serde_json::from_str(json).expect("should deserialize");
        assert_eq!(v.version, "1.19.0");
    }

    #[test]
    fn test_which_finds_executable() {
        // Create a temp executable file
        let mut tmp = NamedTempFile::new().unwrap();
        writeln!(tmp, "#!/bin/sh\necho hello").unwrap();
        tmp.flush().unwrap();

        let path = tmp.path().to_path_buf();
        // Make it executable
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();

        // Test which with a modified PATH
        let dir = path.parent().unwrap();
        let name = path.file_name().unwrap().to_str().unwrap();

        std::env::set_var("PATH", dir);
        let found = which(name).expect("should find");
        assert_eq!(found, path);
    }

    #[test]
    fn test_control_client_new_tcp() {
        let client = ControlClient::new("127.0.0.1:9090").expect("should create");
        match client.transport {
            Transport::Tcp { host, port } => {
                assert_eq!(host, "127.0.0.1");
                assert_eq!(port, 9090);
            }
            _ => panic!("expected Tcp transport"),
        }
    }

    #[test]
    fn test_control_client_new_unix() {
        let client = ControlClient::new("unix:///var/run/mihomo.sock").expect("should create");
        match client.transport {
            Transport::Unix { path } => assert_eq!(path, PathBuf::from("/var/run/mihomo.sock")),
            _ => panic!("expected Unix transport"),
        }
    }

    #[test]
    fn test_control_client_new_unix_connect_error() {
        let client = ControlClient::new("unix:///nonexistent/socket.sock").expect("should create");
        let result = client.version();
        assert!(result.is_err());
        // Connection refused or not found
        assert!(matches!(
            result.unwrap_err().kind(),
            io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
        ));
    }

    #[test]
    fn test_control_client_new_invalid() {
        let result = ControlClient::new("invalid");
        assert!(result.is_err());
    }

    #[test]
    fn test_extract_json_body() {
        let response =
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"version\":\"1.19.0\"}";
        let body = ControlClient::extract_json_body(response).expect("should extract");
        assert_eq!(body, r#"{"version":"1.19.0"}"#);
    }

    #[test]
    fn test_extract_json_body_no_headers() {
        let response = "{\"version\":\"1.19.0\"}";
        let result = ControlClient::extract_json_body(response);
        assert!(result.is_err());
    }

    #[test]
    fn subscription_is_due_and_new_model_exists() {
        // Доказывает, что модуль подписок и модель Subscription существуют.
        let sub = crate::subscription::Subscription::new("https://example.com/sub".into(), 3600);
        assert!(sub.is_due(100));
    }
}

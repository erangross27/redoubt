//! Coarse C2 / exfiltration hunt — who is quietly phoning home.
//!
//! A durable compromise usually *beacons*: the implant opens an outbound connection to its
//! controller and keeps it, or exfiltrates over it. Redoubt has no packet visibility without an
//! entitlement, but it can enumerate the host's **established outbound connections** and their
//! owning process for free (`lsof` on macOS/Linux, `netstat` on Windows) and flag the shape that
//! rarely belongs to ordinary software:
//!
//! * a connection to a **raw public IP** (not a well-known service),
//! * on a **non-standard port** (not 443/80/53/22/…),
//! * owned by a process that is **not** a known browser/updater/system client.
//!
//! **Honest limits (free / no entitlement):** this is a *lead generator*, not a conviction — it
//! sees connections at poll time (a short-lived beacon between polls is missed), it cannot inspect
//! payload, and legitimate software (games, dev tools, custom clients) can match the shape. So the
//! alert is **Medium** and names the process to triage, rather than driving an autonomous kill. The
//! clean discriminator (per-flow bytes, JA3, process provenance) needs the network extension / ESF.

use std::net::IpAddr;

use redoubt_core::{Alert, Severity};

/// Ports that carry the overwhelming majority of legitimate outbound traffic. A connection to one
/// of these is never flagged on port alone.
const COMMON_PORTS: &[u16] = &[
    80, 443, // web
    53, // DNS-over-TCP
    22, // SSH
    25, 465, 587, 143, 993, 110, 995, // mail
    123, // NTP (rare over TCP, but benign)
    5223, // Apple push
    8080, 8443, // common web-alt
];

/// Process-name fragments that legitimately open odd-port outbound connections. Matched
/// case-insensitively as substrings, so `Google Chrome H` and `com.apple.WebKit` both match.
const KNOWN_NET_CLIENTS: &[&str] = &[
    "chrome", "firefox", "safari", "webkit", "brave", "edge", "opera", "google", // browsers/Google
    "com.apple", "apsd", "cloudd", "trustd", "nsurlsession", "networkd", "rapportd", // macOS clients
    "spotify", "slack", "zoom", "teams", "discord", "dropbox", "backupd", "icloud", // common apps
    "sshd", "ssh", "curl", "git", "ollama", "node", "python", // dev/tools the user runs knowingly
    "systemd", "chronyd", "networkmanager", // linux system clients
];

/// One established outbound connection and the process that owns it.
#[derive(Debug, Clone)]
pub struct Connection {
    pub pid: i32,
    pub process: String,
    pub remote_ip: String,
    pub remote_port: u16,
}

/// Polls the host's outbound connections and flags suspicious beacons.
#[derive(Default)]
pub struct BeaconScan;

impl BeaconScan {
    pub fn new() -> Self {
        BeaconScan
    }

    /// Enumerate current established outbound connections and return an alert per suspicious beacon.
    pub fn scan(&self, now_ms: u64) -> Vec<Alert> {
        enumerate_connections()
            .iter()
            .filter_map(|c| assess_connection(c, now_ms))
            .collect()
    }
}

/// Judge one connection. Returns a Medium alert only for the suspicious shape (raw public IP, odd
/// port, unknown process). Loopback/private/link-local destinations and known clients are silent.
pub fn assess_connection(conn: &Connection, now_ms: u64) -> Option<Alert> {
    // Only public destinations can be exfil/C2 — LAN and loopback traffic is not.
    match conn.remote_ip.parse::<IpAddr>() {
        Ok(ip) if is_public(&ip) => {}
        _ => return None,
    }
    if COMMON_PORTS.contains(&conn.remote_port) {
        return None;
    }
    let proc_lower = conn.process.to_ascii_lowercase();
    if KNOWN_NET_CLIENTS
        .iter()
        .any(|c| proc_lower.contains(&c.to_ascii_lowercase()))
    {
        return None;
    }
    Some(Alert {
        ts_ms: now_ms,
        rule_id: "suspicious_outbound_beacon".into(),
        title: "Suspicious outbound connection (possible C2/exfil)".into(),
        severity: Severity::Medium,
        // T1071 Application Layer Protocol (C2). Exfil over the same channel is T1041.
        mitre: Some("T1071".into()),
        detail: format!(
            "process '{}' (pid {}) holds an outbound connection to a raw public IP {}:{} on a \
             non-standard port — an unusual shape for ordinary software; triage whether this is a \
             beacon or exfiltration channel",
            conn.process, conn.pid, conn.remote_ip, conn.remote_port
        ),
        pid: Some(conn.pid),
    })
}

/// Whether an IP is a routable public address (i.e. a plausible C2 destination), excluding
/// loopback, private, link-local and other special ranges that only carry local traffic.
fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                // Carrier-grade NAT 100.64.0.0/10.
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 0x40))
        }
        IpAddr::V6(v6) => {
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // Unique-local fc00::/7 and link-local fe80::/10.
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80)
        }
    }
}

/// Enumerate established outbound TCP connections with their owning process, using the platform's
/// standard tool. Returns an empty list (rather than failing) if the tool is unavailable.
fn enumerate_connections() -> Vec<Connection> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        lsof_connections()
    }
    #[cfg(target_os = "windows")]
    {
        windows_connections()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        Vec::new()
    }
}

/// Enumerate Windows established TCP connections with their owning process using the stock
/// `Get-NetTCPConnection` cmdlet. The command emits tab-delimited fields and never interpolates
/// untrusted input into PowerShell source.
#[cfg(target_os = "windows")]
fn windows_connections() -> Vec<Connection> {
    use std::collections::HashMap;
    use std::process::Command;
    use sysinfo::System;

    let script = "Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | \
                  ForEach-Object { Write-Output \"$($_.OwningProcess)`t$($_.RemoteAddress)`t$($_.RemotePort)\" }";
    let output = match Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
    {
        Ok(output) if output.status.success() => output,
        Ok(output) => {
            tracing::debug!(status = ?output.status.code(), "Get-NetTCPConnection failed; skipping beacon hunt");
            return Vec::new();
        }
        Err(error) => {
            tracing::debug!(%error, "PowerShell unavailable; skipping beacon hunt");
            return Vec::new();
        }
    };
    let mut system = System::new();
    system.refresh_processes();
    let names: HashMap<i32, String> = system
        .processes()
        .iter()
        .map(|(pid, process)| (pid.as_u32() as i32, process.name().to_string()))
        .collect();
    parse_windows_connections(&String::from_utf8_lossy(&output.stdout), &names)
}

#[cfg(any(target_os = "windows", test))]
fn parse_windows_connections(
    text: &str,
    process_names: &std::collections::HashMap<i32, String>,
) -> Vec<Connection> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.trim().split('\t');
            let pid = fields.next()?.parse::<i32>().ok()?;
            let remote_ip = fields.next()?.trim().trim_matches('[').trim_matches(']');
            let remote_port = fields.next()?.parse::<u16>().ok()?;
            Some(Connection {
                pid,
                process: process_names
                    .get(&pid)
                    .cloned()
                    .unwrap_or_else(|| format!("pid-{pid}")),
                remote_ip: remote_ip.into(),
                remote_port,
            })
        })
        .collect()
}

/// Enumerate established outbound connections via `lsof` field mode (macOS/Linux).
///
/// We use `-F pcn` (machine-readable records: `p`id, `c`ommand, `n`ame) rather than the columnar
/// output because the default `COMMAND` column is truncated to a few characters — which would make
/// "Google Chrome Helper" print as "Google" and slip past the known-client allowlist — and full
/// command names contain spaces that break whitespace splitting. Field mode is unambiguous.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn lsof_connections() -> Vec<Connection> {
    use std::process::Command;
    let out = match Command::new("lsof")
        .args(["-nP", "-iTCP", "-sTCP:ESTABLISHED", "-Fpcn"])
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            tracing::debug!(error = %e, "lsof unavailable; skipping beacon hunt");
            return Vec::new();
        }
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut conns = Vec::new();
    let mut pid = 0i32;
    let mut command = String::new();
    for line in text.lines() {
        // Each record line is a single ASCII tag char (`p`/`c`/`n`) followed by its value.
        let Some(tag) = line.chars().next() else {
            continue;
        };
        let rest = &line[1..];
        match tag {
            'p' => pid = rest.parse().unwrap_or(0),
            'c' => command = rest.to_string(),
            'n' => {
                // A name record like `local->remote`; each process may have several.
                if let Some((_local, remote)) = rest.split_once("->") {
                    if let Some((ip, port)) = parse_endpoint(remote) {
                        conns.push(Connection {
                            pid,
                            process: command.clone(),
                            remote_ip: ip,
                            remote_port: port,
                        });
                    }
                }
            }
            _ => {}
        }
    }
    conns
}

/// Parse an `lsof`-style endpoint (`1.2.3.4:443`, `[2001:db8::1]:443`) into `(ip, port)`.
/// Only the `lsof` path (macOS/Linux) calls this outside tests; allow it to be unused on Windows.
#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", test)),
    allow(dead_code)
)]
fn parse_endpoint(s: &str) -> Option<(String, u16)> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('[') {
        // IPv6: [addr]:port
        let (addr, port) = rest.split_once("]:")?;
        Some((addr.to_string(), port.parse().ok()?))
    } else {
        // IPv4: addr:port
        let (addr, port) = s.rsplit_once(':')?;
        Some((addr.to_string(), port.parse().ok()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(process: &str, ip: &str, port: u16) -> Connection {
        Connection {
            pid: 4242,
            process: process.into(),
            remote_ip: ip.into(),
            remote_port: port,
        }
    }

    #[test]
    fn flags_unknown_process_beaconing_to_public_ip_on_odd_port() {
        let a = assess_connection(&conn("kworker", "93.184.216.34", 4444), 1).expect("flag");
        assert_eq!(a.severity, Severity::Medium);
        assert_eq!(a.mitre.as_deref(), Some("T1071"));
        assert_eq!(a.pid, Some(4242));
    }

    #[test]
    fn ignores_common_ports() {
        assert!(assess_connection(&conn("kworker", "93.184.216.34", 443), 1).is_none());
        assert!(assess_connection(&conn("kworker", "93.184.216.34", 80), 1).is_none());
    }

    #[test]
    fn ignores_known_clients_even_on_odd_ports() {
        assert!(assess_connection(&conn("Google Chrome H", "93.184.216.34", 8888), 1).is_none());
        assert!(assess_connection(&conn("com.apple.WebKit.Net", "17.253.1.1", 5000), 1).is_none());
    }

    #[test]
    fn ignores_private_and_loopback_destinations() {
        assert!(assess_connection(&conn("kworker", "192.168.1.20", 4444), 1).is_none());
        assert!(assess_connection(&conn("kworker", "10.0.0.5", 4444), 1).is_none());
        assert!(assess_connection(&conn("kworker", "127.0.0.1", 4444), 1).is_none());
        assert!(assess_connection(&conn("kworker", "169.254.1.1", 4444), 1).is_none());
    }

    #[test]
    fn parses_ipv4_and_ipv6_endpoints() {
        assert_eq!(
            parse_endpoint("140.82.113.26:443"),
            Some(("140.82.113.26".into(), 443))
        );
        assert_eq!(
            parse_endpoint("[2606:4700::1]:8443"),
            Some(("2606:4700::1".into(), 8443))
        );
        assert_eq!(parse_endpoint("garbage"), None);
    }

    #[test]
    fn parses_windows_connection_rows_and_resolves_processes() {
        let names = std::collections::HashMap::from([(4242, "implant.exe".to_string())]);
        let connections = parse_windows_connections(
            "4242\t93.184.216.34\t4444\r\n9999\t127.0.0.1\t80\r\n",
            &names,
        );
        assert_eq!(connections.len(), 2);
        assert_eq!(connections[0].process, "implant.exe");
        assert_eq!(connections[0].remote_port, 4444);
        assert_eq!(connections[1].process, "pid-9999");
    }
}

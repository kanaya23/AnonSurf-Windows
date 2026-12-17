use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SplitTunnelMode {
    Off,
    Exclude,
    Include,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SplitTunnelConfig {
    pub mode: SplitTunnelMode,
    pub apps: Vec<String>,
}

impl Default for SplitTunnelConfig {
    fn default() -> Self {
        Self {
            mode: SplitTunnelMode::Off,
            apps: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeakCounters {
    pub dns_intercepted: u64,
    pub udp_dropped: u64,
    pub ipv6_blocked: u64,
    pub tcp_tor_streams: u64,
    pub tcp_direct_streams: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelPolicy {
    pub allow_lan: bool,
    pub allow_tailscale: bool,
    pub split_tunnel: SplitTunnelConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelStartParams {
    pub tor_socks_port: u16,
    pub tor_dns_port: u16,
    pub tor_pid: u32,
    pub wintun_dll_path: String,
    pub policy: TunnelPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum HelperCommand {
    Auth { token: String },
    PrepareUplink,
    StartTunnel { params: TunnelStartParams },
    StopTunnel,
    UpdatePolicy { policy: TunnelPolicy },
    PauseForCaptivePortal,
    ResumeFromCaptivePortal,
    UpdatePhysicalInterface,
    GetStatus,
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HelperRequest {
    pub id: u64,
    #[serde(flatten)]
    pub command: HelperCommand,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UplinkInfo {
    pub port: u16,
    pub username: String,
    pub password: String,
    pub physical_if_index: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HelperStatus {
    pub tunnel_active: bool,
    pub kill_switch_engaged: bool,
    pub captive_portal_bypass: bool,
    pub physical_if_index: u32,
    pub wintun_luid: u64,
    pub uplink_port: Option<u16>,
    pub leak_counters: LeakCounters,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HelperResponse {
    pub id: u64,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uplink: Option<UplinkInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<HelperStatus>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum HelperPushEvent {
    KillSwitchEngaged { reason: String },
    LeakTelemetry { counters: LeakCounters },
}

pub fn validate_auth_token(expected: &str, provided: &str) -> bool {
    if expected.is_empty() || expected.len() != provided.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (a, b) in expected.bytes().zip(provided.bytes()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_auth_tokens_constant_time() {
        assert!(validate_auth_token("abcdef1234", "abcdef1234"));
        assert!(!validate_auth_token("abcdef1234", "abcdef1235"));
        assert!(!validate_auth_token("abcdef1234", "short"));
        assert!(!validate_auth_token("", ""));
    }

    #[test]
    fn parses_json_rpc_requests() {
        let raw = r#"{"id":7,"cmd":"update_policy","policy":{"allowLan":true,"allowTailscale":true,"splitTunnel":{"mode":"exclude","apps":["discord.exe"]}}}"#;
        let req: HelperRequest = serde_json::from_str(raw).unwrap();
        assert_eq!(req.id, 7);
        match req.command {
            HelperCommand::UpdatePolicy { policy } => {
                assert!(policy.allow_lan);
                assert_eq!(policy.split_tunnel.mode, SplitTunnelMode::Exclude);
                assert_eq!(policy.split_tunnel.apps, vec!["discord.exe"]);
            }
            _ => panic!("Unexpected command variant"),
        }
    }
}

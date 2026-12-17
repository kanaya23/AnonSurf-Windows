use std::net::Ipv4Addr;
use std::path::Path;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::AF_INET;
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::protocol::{SplitTunnelConfig, SplitTunnelMode};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteAction {
    TorIsolated(String),
    DirectPhysical(String),
}

pub fn normalize_app_name(name: &str) -> String {
    Path::new(name.trim())
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(name.trim())
        .to_ascii_lowercase()
}

pub fn decide_route(app_name: Option<&str>, split: &SplitTunnelConfig) -> RouteAction {
    let resolved = app_name
        .map(normalize_app_name)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());

    let listed = split
        .apps
        .iter()
        .any(|entry| normalize_app_name(entry) == resolved);

    match split.mode {
        SplitTunnelMode::Off => RouteAction::TorIsolated(resolved),
        SplitTunnelMode::Exclude => {
            if listed {
                RouteAction::DirectPhysical(resolved)
            } else {
                RouteAction::TorIsolated(resolved)
            }
        }
        SplitTunnelMode::Include => {
            if listed {
                RouteAction::TorIsolated(resolved)
            } else {
                RouteAction::DirectPhysical(resolved)
            }
        }
    }
}

pub fn resolve_process_by_tcp_port(src_ip: Ipv4Addr, src_port: u16) -> Option<String> {
    let target_ip_nbo = u32::from_ne_bytes(src_ip.octets());
    let target_port_nbo = src_port.to_be() as u32;

    let mut size: u32 = 0;
    let first = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };

    if first != ERROR_INSUFFICIENT_BUFFER && first != NO_ERROR {
        return None;
    }
    if size == 0 {
        return None;
    }

    let mut buf = vec![0u8; size as usize + 1024];
    let res = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut _,
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if res != NO_ERROR {
        return None;
    }

    let table = unsafe { &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
    let count = table.dwNumEntries as usize;
    let rows_ptr = table.table.as_ptr();

    for i in 0..count {
        let row: MIB_TCPROW_OWNER_PID = unsafe { std::ptr::read_unaligned(rows_ptr.add(i)) };
        let row_port = row.dwLocalPort & 0xffff;
        if row_port == target_port_nbo && (row.dwLocalAddr == target_ip_nbo || row.dwLocalAddr == 0) {
            if let Some(name) = query_pid_basename(row.dwOwningPid) {
                return Some(name);
            }
        }
    }
    None
}

pub fn query_pid_basename(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut path_buf = [0u16; 512];
    let mut len = path_buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, path_buf.as_mut_ptr(), &mut len) };
    unsafe { CloseHandle(handle) };
    if ok == 0 || len == 0 {
        return None;
    }
    let full = String::from_utf16_lossy(&path_buf[..len as usize]);
    Some(normalize_app_name(&full))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_tunnel_decisions_match_modes() {
        let off = SplitTunnelConfig::default();
        assert_eq!(
            decide_route(Some("curl.exe"), &off),
            RouteAction::TorIsolated("curl.exe".into())
        );

        let exclude = SplitTunnelConfig {
            mode: SplitTunnelMode::Exclude,
            apps: vec!["Discord.exe".into()],
        };
        assert_eq!(
            decide_route(Some("C:\\Apps\\discord.exe"), &exclude),
            RouteAction::DirectPhysical("discord.exe".into())
        );
        assert_eq!(
            decide_route(Some("curl.exe"), &exclude),
            RouteAction::TorIsolated("curl.exe".into())
        );

        let include = SplitTunnelConfig {
            mode: SplitTunnelMode::Include,
            apps: vec!["curl.exe".into()],
        };
        assert_eq!(
            decide_route(Some("curl.exe"), &include),
            RouteAction::TorIsolated("curl.exe".into())
        );
        assert_eq!(
            decide_route(Some("brave.exe"), &include),
            RouteAction::DirectPhysical("brave.exe".into())
        );
    }
}

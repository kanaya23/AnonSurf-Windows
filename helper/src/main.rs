mod dns;
mod ipc;
mod process;
mod protocol;
mod tun;
mod uplink;
mod watchdog;
mod wfp;

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, RwLock};
use protocol::{
    validate_auth_token, HelperCommand, HelperRequest, HelperResponse, HelperStatus,
    SplitTunnelConfig, TunnelPolicy, UplinkInfo,
};
use tun::{start_wintun_tunnel, AtomicCounters, TunHandle};
use uplink::{detect_physical_if_index, UplinkCredentials, UplinkServer};
use watchdog::{is_pid_alive, spawn_deadman_timer, spawn_parent_watchdog};
use wfp::WfpSession;

struct CliArgs {
    mode: String,
    pipe: String,
    token: String,
    parent_pid: u32,
    auto_revert_seconds: u64,
    uplink_port: u16,
    uplink_user: String,
    uplink_pass: String,
}

fn parse_args() -> CliArgs {
    let args: Vec<String> = std::env::args().collect();
    let mut out = CliArgs {
        mode: "helper".into(),
        pipe: String::new(),
        token: String::new(),
        parent_pid: 0,
        auto_revert_seconds: 0,
        uplink_port: 0,
        uplink_user: String::new(),
        uplink_pass: String::new(),
    };
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" if i + 1 < args.len() => {
                out.mode = args[i + 1].clone();
                i += 2;
            }
            "--pipe" if i + 1 < args.len() => {
                out.pipe = args[i + 1].clone();
                i += 2;
            }
            "--token" if i + 1 < args.len() => {
                out.token = args[i + 1].clone();
                i += 2;
            }
            "--parent-pid" if i + 1 < args.len() => {
                out.parent_pid = args[i + 1].parse().unwrap_or(0);
                i += 2;
            }
            "--auto-revert-seconds" if i + 1 < args.len() => {
                out.auto_revert_seconds = args[i + 1].parse().unwrap_or(0);
                i += 2;
            }
            "--port" if i + 1 < args.len() => {
                out.uplink_port = args[i + 1].parse().unwrap_or(0);
                i += 2;
            }
            "--user" if i + 1 < args.len() => {
                out.uplink_user = args[i + 1].clone();
                i += 2;
            }
            "--pass" if i + 1 < args.len() => {
                out.uplink_pass = args[i + 1].clone();
                i += 2;
            }
            _ => i += 1,
        }
    }
    out
}

fn generate_random_hex(bytes: usize) -> String {
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0xdeadbeef);
    let pid = std::process::id() as u128;
    let mut s = seed ^ (pid << 32);
    let mut out = String::with_capacity(bytes * 2);
    for _ in 0..bytes {
        s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        out.push_str(&format!("{:02x}", ((s >> 24) & 0xff) as u8));
    }
    out
}

struct HelperState {
    runtime: tokio::runtime::Runtime,
    phys_if: Arc<AtomicU32>,
    uplink_server: Option<UplinkServer>,
    uplink_creds: Option<UplinkCredentials>,
    tun_handle: Option<TunHandle>,
    wfp_session: Option<WfpSession>,
    policy: TunnelPolicy,
    split_cfg: Arc<RwLock<SplitTunnelConfig>>,
    allow_tailscale: Arc<AtomicBool>,
    counters: Arc<AtomicCounters>,
    kill_switch_engaged: Arc<AtomicBool>,
    captive_portal_bypass: bool,
    tor_pid: Arc<AtomicU32>,
}

impl HelperState {
    fn new(runtime: tokio::runtime::Runtime) -> Self {
        let phys = detect_physical_if_index(None);
        Self {
            runtime,
            phys_if: Arc::new(AtomicU32::new(phys)),
            uplink_server: None,
            uplink_creds: None,
            tun_handle: None,
            wfp_session: None,
            policy: TunnelPolicy {
                allow_lan: true,
                allow_tailscale: true,
                split_tunnel: SplitTunnelConfig::default(),
            },
            split_cfg: Arc::new(RwLock::new(SplitTunnelConfig::default())),
            allow_tailscale: Arc::new(AtomicBool::new(true)),
            counters: Arc::new(AtomicCounters::default()),
            kill_switch_engaged: Arc::new(AtomicBool::new(false)),
            captive_portal_bypass: false,
            tor_pid: Arc::new(AtomicU32::new(0)),
        }
    }

    fn status(&self) -> HelperStatus {
        HelperStatus {
            tunnel_active: self.tun_handle.is_some(),
            kill_switch_engaged: self.kill_switch_engaged.load(Ordering::Relaxed),
            captive_portal_bypass: self.captive_portal_bypass,
            physical_if_index: self.phys_if.load(Ordering::Relaxed),
            wintun_luid: self.tun_handle.as_ref().map(|t| t.luid).unwrap_or(0),
            uplink_port: self.uplink_server.as_ref().map(|u| u.port),
            leak_counters: self.counters.snapshot(),
        }
    }

    fn teardown_all(&mut self) {
        self.tor_pid.store(0, Ordering::SeqCst);
        self.kill_switch_engaged.store(false, Ordering::SeqCst);
        self.wfp_session.take();
        if let Some(t) = self.tun_handle.take() {
            t.stop();
        }
        if let Some(u) = self.uplink_server.take() {
            u.stop();
        }
        self.uplink_creds = None;
    }

    fn handle_command(&mut self, cmd: HelperCommand) -> Result<Option<UplinkInfo>, String> {
        match cmd {
            HelperCommand::Auth { .. } => Ok(None),
            HelperCommand::PrepareUplink => {
                if self.uplink_server.is_none() {
                    let phys = detect_physical_if_index(None);
                    self.phys_if.store(phys, Ordering::Relaxed);
                    let creds = UplinkCredentials {
                        username: generate_random_hex(8),
                        password: generate_random_hex(12),
                    };
                    let srv = self
                        .runtime
                        .block_on(UplinkServer::start(0, creds.clone(), self.phys_if.clone()))
                        .map_err(|e| format!("Failed to start uplink relay: {e}"))?;
                    self.uplink_server = Some(srv);
                    self.uplink_creds = Some(creds);
                }
                let srv = self.uplink_server.as_ref().unwrap();
                let creds = self.uplink_creds.as_ref().unwrap();
                Ok(Some(UplinkInfo {
                    port: srv.port,
                    username: creds.username.clone(),
                    password: creds.password.clone(),
                    physical_if_index: self.phys_if.load(Ordering::Relaxed),
                }))
            }
            HelperCommand::StartTunnel { params } => {
                self.policy = params.policy.clone();
                *self.split_cfg.write().unwrap() = params.policy.split_tunnel.clone();
                self.allow_tailscale
                    .store(params.policy.allow_tailscale, Ordering::SeqCst);
                self.kill_switch_engaged.store(false, Ordering::SeqCst);
                self.captive_portal_bypass = false;
                self.tor_pid.store(params.tor_pid, Ordering::SeqCst);

                if self.tun_handle.is_none() {
                    let tun = start_wintun_tunnel(
                        &params.wintun_dll_path,
                        params.tor_socks_port,
                        params.tor_dns_port,
                        self.phys_if.clone(),
                        self.split_cfg.clone(),
                        self.allow_tailscale.clone(),
                        self.kill_switch_engaged.clone(),
                        self.counters.clone(),
                        self.runtime.handle().clone(),
                    )?;
                    let wfp = WfpSession::open(tun.luid, &self.policy)?;
                    self.tun_handle = Some(tun);
                    self.wfp_session = Some(wfp);
                }

                // Watchdog thread: if tor_pid dies unexpectedly while tunnel is active, lock kill_switch_engaged
                let watched_pid = params.tor_pid;
                let tor_pid_ref = self.tor_pid.clone();
                let ks_ref = self.kill_switch_engaged.clone();
                if watched_pid != 0 {
                    std::thread::spawn(move || {
                        while tor_pid_ref.load(Ordering::Relaxed) == watched_pid {
                            if !is_pid_alive(watched_pid) {
                                if tor_pid_ref.load(Ordering::Relaxed) == watched_pid {
                                    ks_ref.store(true, Ordering::SeqCst);
                                }
                                break;
                            }
                            std::thread::sleep(std::time::Duration::from_millis(500));
                        }
                    });
                }

                Ok(None)
            }
            HelperCommand::StopTunnel | HelperCommand::Shutdown => {
                self.teardown_all();
                Ok(None)
            }
            HelperCommand::UpdatePolicy { policy } => {
                self.policy = policy.clone();
                *self.split_cfg.write().unwrap() = policy.split_tunnel.clone();
                self.allow_tailscale
                    .store(policy.allow_tailscale, Ordering::SeqCst);
                if let Some(wfp) = self.wfp_session.as_mut() {
                    wfp.apply_policy(&self.policy, self.captive_portal_bypass)?;
                }
                Ok(None)
            }
            HelperCommand::PauseForCaptivePortal => {
                self.captive_portal_bypass = true;
                if let Some(wfp) = self.wfp_session.as_mut() {
                    wfp.apply_policy(&self.policy, true)?;
                }
                Ok(None)
            }
            HelperCommand::ResumeFromCaptivePortal => {
                self.captive_portal_bypass = false;
                if let Some(wfp) = self.wfp_session.as_mut() {
                    wfp.apply_policy(&self.policy, false)?;
                }
                Ok(None)
            }
            HelperCommand::UpdatePhysicalInterface => {
                let phys = detect_physical_if_index(None);
                if phys != 0 {
                    self.phys_if.store(phys, Ordering::Relaxed);
                }
                Ok(None)
            }
            HelperCommand::GetStatus => Ok(None),
        }
    }
}

fn main() {
    let args = parse_args();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Failed to start tokio runtime");

    if args.mode == "uplink-only" {
        let phys = Arc::new(AtomicU32::new(detect_physical_if_index(None)));
        let creds = UplinkCredentials {
            username: args.uplink_user,
            password: args.uplink_pass,
        };
        let srv = runtime
            .block_on(UplinkServer::start(args.uplink_port, creds, phys.clone()))
            .expect("Failed to start uplink-only server");
        println!(
            "{{\"port\":{},\"physIf\":{}}}",
            srv.port,
            phys.load(Ordering::Relaxed)
        );
        runtime.block_on(async {
            let _ = tokio::signal::ctrl_c().await;
        });
        srv.stop();
        return;
    }

    if args.pipe.is_empty() || args.token.is_empty() {
        eprintln!("Usage: anonsurf-helper --pipe <name> --token <hex> [--parent-pid <pid>] [--auto-revert-seconds <N>]");
        std::process::exit(2);
    }

    let state = Arc::new(std::sync::Mutex::new(HelperState::new(runtime)));

    if args.parent_pid != 0 {
        let s = state.clone();
        spawn_parent_watchdog(args.parent_pid, move || {
            if let Ok(mut guard) = s.lock() {
                guard.teardown_all();
            }
            std::process::exit(0);
        });
    }

    if args.auto_revert_seconds > 0 {
        let s = state.clone();
        spawn_deadman_timer(args.auto_revert_seconds, move || {
            if let Ok(mut guard) = s.lock() {
                guard.teardown_all();
            }
            std::process::exit(0);
        });
    }

    let pipe_file = ipc::create_secured_pipe(&args.pipe).expect("Failed to open helper pipe");
    let mut authenticated = false;

    ipc::serve_pipe_loop(pipe_file, |raw| {
        let req: HelperRequest = match serde_json::from_str(raw) {
            Ok(r) => r,
            Err(e) => {
                let rep = HelperResponse {
                    id: 0,
                    ok: false,
                    error: Some(format!("Malformed request: {e}")),
                    uplink: None,
                    status: None,
                };
                return (serde_json::to_string(&rep).unwrap(), false);
            }
        };

        if !authenticated {
            if let HelperCommand::Auth { token } = &req.command {
                if validate_auth_token(&args.token, token) {
                    authenticated = true;
                    let rep = HelperResponse {
                        id: req.id,
                        ok: true,
                        error: None,
                        uplink: None,
                        status: None,
                    };
                    return (serde_json::to_string(&rep).unwrap(), false);
                }
            }
            let rep = HelperResponse {
                id: req.id,
                ok: false,
                error: Some("Unauthorized pipe client".into()),
                uplink: None,
                status: None,
            };
            return (serde_json::to_string(&rep).unwrap(), true);
        }

        let is_shutdown = matches!(req.command, HelperCommand::Shutdown);
        let mut guard = state.lock().unwrap();
        match guard.handle_command(req.command) {
            Ok(uplink) => {
                let rep = HelperResponse {
                    id: req.id,
                    ok: true,
                    error: None,
                    uplink,
                    status: Some(guard.status()),
                };
                (serde_json::to_string(&rep).unwrap(), is_shutdown)
            }
            Err(err) => {
                let rep = HelperResponse {
                    id: req.id,
                    ok: false,
                    error: Some(err),
                    uplink: None,
                    status: Some(guard.status()),
                };
                (serde_json::to_string(&rep).unwrap(), false)
            }
        }
    });

    if let Ok(mut guard) = state.lock() {
        guard.teardown_all();
    };
}

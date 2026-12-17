use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use libloading::Library;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CreateIpForwardEntry2, CreateUnicastIpAddressEntry, InitializeIpForwardEntry,
    InitializeUnicastIpAddressEntry, MIB_IPFORWARD_ROW2, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{AF_INET, IpPrefixOriginManual, IpSuffixOriginManual};
use windows_sys::Win32::System::Threading::WaitForSingleObject;

use crate::dns::{build_ipv4_udp_reply, forward_dns_query, parse_ipv4_udp};
use crate::process::{
    decide_route, normalize_app_name, resolve_process_by_tcp_port, RouteAction,
};
use crate::protocol::{LeakCounters, SplitTunnelConfig};
use crate::uplink::connect_direct_via_physical;

const WINTUN_RING_CAPACITY: u32 = 0x40_0000; // 4 MiB

type WintunAdapterHandle = *mut c_void;
type WintunSessionHandle = *mut c_void;

type FnWintunCreateAdapter = unsafe extern "system" fn(
    name: *const u16,
    tunnel_type: *const u16,
    requested_guid: *const c_void,
) -> WintunAdapterHandle;
type FnWintunCloseAdapter = unsafe extern "system" fn(adapter: WintunAdapterHandle);
type FnWintunGetAdapterLuid =
    unsafe extern "system" fn(adapter: WintunAdapterHandle, luid: *mut NET_LUID_LH);
type FnWintunStartSession =
    unsafe extern "system" fn(adapter: WintunAdapterHandle, capacity: u32) -> WintunSessionHandle;
type FnWintunEndSession = unsafe extern "system" fn(session: WintunSessionHandle);
type FnWintunGetReadWaitEvent = unsafe extern "system" fn(session: WintunSessionHandle) -> HANDLE;
type FnWintunReceivePacket =
    unsafe extern "system" fn(session: WintunSessionHandle, packet_size: *mut u32) -> *mut u8;
type FnWintunReleaseReceivePacket =
    unsafe extern "system" fn(session: WintunSessionHandle, packet: *const u8);
type FnWintunAllocateSendPacket =
    unsafe extern "system" fn(session: WintunSessionHandle, packet_size: u32) -> *mut u8;
type FnWintunSendPacket = unsafe extern "system" fn(session: WintunSessionHandle, packet: *const u8);

struct WintunApi {
    _lib: Library,
    create_adapter: FnWintunCreateAdapter,
    close_adapter: FnWintunCloseAdapter,
    get_adapter_luid: FnWintunGetAdapterLuid,
    start_session: FnWintunStartSession,
    end_session: FnWintunEndSession,
    get_read_wait_event: FnWintunGetReadWaitEvent,
    receive_packet: FnWintunReceivePacket,
    release_receive_packet: FnWintunReleaseReceivePacket,
    allocate_send_packet: FnWintunAllocateSendPacket,
    send_packet: FnWintunSendPacket,
}

impl WintunApi {
    fn load(dll_path: &str) -> Result<Self, String> {
        unsafe {
            let lib = Library::new(dll_path)
                .map_err(|e| format!("Failed to load wintun.dll at {dll_path}: {e}"))?;
            let create_adapter = *lib.get::<FnWintunCreateAdapter>(b"WintunCreateAdapter\0").map_err(|e| e.to_string())?;
            let close_adapter = *lib.get::<FnWintunCloseAdapter>(b"WintunCloseAdapter\0").map_err(|e| e.to_string())?;
            let get_adapter_luid = *lib.get::<FnWintunGetAdapterLuid>(b"WintunGetAdapterLUID\0").map_err(|e| e.to_string())?;
            let start_session = *lib.get::<FnWintunStartSession>(b"WintunStartSession\0").map_err(|e| e.to_string())?;
            let end_session = *lib.get::<FnWintunEndSession>(b"WintunEndSession\0").map_err(|e| e.to_string())?;
            let get_read_wait_event = *lib.get::<FnWintunGetReadWaitEvent>(b"WintunGetReadWaitEvent\0").map_err(|e| e.to_string())?;
            let receive_packet = *lib.get::<FnWintunReceivePacket>(b"WintunReceivePacket\0").map_err(|e| e.to_string())?;
            let release_receive_packet = *lib.get::<FnWintunReleaseReceivePacket>(b"WintunReleaseReceivePacket\0").map_err(|e| e.to_string())?;
            let allocate_send_packet = *lib.get::<FnWintunAllocateSendPacket>(b"WintunAllocateSendPacket\0").map_err(|e| e.to_string())?;
            let send_packet = *lib.get::<FnWintunSendPacket>(b"WintunSendPacket\0").map_err(|e| e.to_string())?;
            Ok(Self {
                _lib: lib,
                create_adapter,
                close_adapter,
                get_adapter_luid,
                start_session,
                end_session,
                get_read_wait_event,
                receive_packet,
                release_receive_packet,
                allocate_send_packet,
                send_packet,
            })
        }
    }
}

#[derive(Default)]
pub struct AtomicCounters {
    pub dns_intercepted: AtomicU64,
    pub udp_dropped: AtomicU64,
    pub ipv6_blocked: AtomicU64,
    pub tcp_tor_streams: AtomicU64,
    pub tcp_direct_streams: AtomicU64,
}

impl AtomicCounters {
    pub fn snapshot(&self) -> LeakCounters {
        LeakCounters {
            dns_intercepted: self.dns_intercepted.load(Ordering::Relaxed),
            udp_dropped: self.udp_dropped.load(Ordering::Relaxed),
            ipv6_blocked: self.ipv6_blocked.load(Ordering::Relaxed),
            tcp_tor_streams: self.tcp_tor_streams.load(Ordering::Relaxed),
            tcp_direct_streams: self.tcp_direct_streams.load(Ordering::Relaxed),
        }
    }
}

pub struct TunHandle {
    pub luid: u64,
    stop_flag: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl TunHandle {
    pub fn stop(mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        for h in self.threads.drain(..) {
            let _ = h.join();
        }
    }
}

struct VirtualDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

impl VirtualDevice {
    fn new() -> Self {
        Self {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        }
    }
}

struct MemRxToken(Vec<u8>);
impl RxToken for MemRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        f(&mut self.0)
    }
}

struct MemTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for MemTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for VirtualDevice {
    type RxToken<'a> = MemRxToken where Self: 'a;
    type TxToken<'a> = MemTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx.pop_front()?;
        Some((MemRxToken(pkt), MemTxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(MemTxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1500;
        caps
    }
}

struct FlowRelay {
    handle: SocketHandle,
    to_upstream: mpsc::Sender<Vec<u8>>,
    from_upstream: mpsc::Receiver<Vec<u8>>,
    pending_rx: Option<Vec<u8>>,
    pending_tx: Vec<u8>,
    pending_tx_off: usize,
    upstream_closed: bool,
    half_closed: bool,
}

fn is_tailscale_process(app_name: Option<&str>) -> bool {
    app_name
        .map(normalize_app_name)
        .map(|name| name == "tailscaled.exe" || name == "tailscale-ipn.exe")
        .unwrap_or(false)
}

fn flush_pending_tx<F>(pending_tx: &mut Vec<u8>, pending_tx_off: &mut usize, mut write_fn: F) -> bool
where
    F: FnMut(&[u8]) -> Option<usize>,
{
    while *pending_tx_off < pending_tx.len() {
        let Some(written) = write_fn(&pending_tx[*pending_tx_off..]) else {
            return false;
        };
        if written == 0 {
            return false;
        }
        *pending_tx_off += written;
    }
    if *pending_tx_off >= pending_tx.len() {
        pending_tx.clear();
        *pending_tx_off = 0;
    }
    true
}

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
struct FlowKey {
    src_ip: [u8; 4],
    src_port: u16,
    dst_ip: [u8; 4],
    dst_port: u16,
}

struct SharedSession {
    api: WintunApi,
    adapter: WintunAdapterHandle,
    session: WintunSessionHandle,
}

unsafe impl Send for SharedSession {}
unsafe impl Sync for SharedSession {}

impl SharedSession {
    fn send_packet(&self, data: &[u8]) {
        if data.is_empty() || data.len() > 65535 {
            return;
        }
        unsafe {
            let ptr = (self.api.allocate_send_packet)(self.session, data.len() as u32);
            if !ptr.is_null() {
                std::ptr::copy_nonoverlapping(data.as_ptr(), ptr, data.len());
                (self.api.send_packet)(self.session, ptr);
            }
        }
    }
}

impl Drop for SharedSession {
    fn drop(&mut self) {
        unsafe {
            if !self.session.is_null() {
                (self.api.end_session)(self.session);
            }
            if !self.adapter.is_null() {
                (self.api.close_adapter)(self.adapter);
            }
        }
    }
}

pub fn start_wintun_tunnel(
    dll_path: &str,
    tor_socks_port: u16,
    tor_dns_port: u16,
    phys_if: Arc<AtomicU32>,
    split_cfg: Arc<RwLock<SplitTunnelConfig>>,
    allow_tailscale: Arc<AtomicBool>,
    kill_switch_engaged: Arc<AtomicBool>,
    counters: Arc<AtomicCounters>,
    tokio_handle: tokio::runtime::Handle,
) -> Result<TunHandle, String> {
    let api = WintunApi::load(dll_path)?;
    let name_w = wide("AnonSurf Tor Tunnel");
    let type_w = wide("AnonSurf");

    let adapter = unsafe { (api.create_adapter)(name_w.as_ptr(), type_w.as_ptr(), std::ptr::null()) };
    if adapter.is_null() {
        return Err("WintunCreateAdapter failed (ensure Administrator privileges).".into());
    }

    let mut luid = NET_LUID_LH { Value: 0 };
    unsafe {
        (api.get_adapter_luid)(adapter, &mut luid);
    }
    let luid_val = unsafe { luid.Value };

    if let Err(e) = configure_wintun_network(luid) {
        unsafe {
            (api.close_adapter)(adapter);
        }
        return Err(e);
    }

    let session = unsafe { (api.start_session)(adapter, WINTUN_RING_CAPACITY) };
    if session.is_null() {
        unsafe {
            (api.close_adapter)(adapter);
        }
        return Err("WintunStartSession failed.".into());
    }

    let shared = Arc::new(SharedSession {
        api,
        adapter,
        session,
    });
    let stop_flag = Arc::new(AtomicBool::new(false));
    let (tcp_pkt_tx, tcp_pkt_rx) = std::sync::mpsc::channel::<Vec<u8>>();

    // Reader thread: reads packets from Wintun ring, dispatches UDP/53 to DNS, drops non-53 UDP, passes TCP to smoltcp thread
    let shared_reader = shared.clone();
    let stop_reader = stop_flag.clone();
    let counters_reader = counters.clone();
    let rt_reader = tokio_handle.clone();

    let reader_thread = std::thread::spawn(move || {
        let wait_event = unsafe { (shared_reader.api.get_read_wait_event)(shared_reader.session) };
        while !stop_reader.load(Ordering::Relaxed) {
            let mut size: u32 = 0;
            let ptr = unsafe { (shared_reader.api.receive_packet)(shared_reader.session, &mut size) };
            if ptr.is_null() {
                unsafe {
                    let _ = WaitForSingleObject(wait_event, 25);
                }
                continue;
            }
            let pkt = unsafe { std::slice::from_raw_parts(ptr, size as usize).to_vec() };
            unsafe {
                (shared_reader.api.release_receive_packet)(shared_reader.session, ptr);
            }

            if pkt.len() < 20 {
                continue;
            }
            let version = pkt[0] >> 4;
            if version == 6 {
                counters_reader.ipv6_blocked.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if version != 4 {
                continue;
            }
            let proto = pkt[9];
            if proto == 17 {
                if let Some(udp) = parse_ipv4_udp(&pkt) {
                    if udp.dst_port == 53 {
                        counters_reader.dns_intercepted.fetch_add(1, Ordering::Relaxed);
                        let src_ip = udp.src_ip;
                        let dst_ip = udp.dst_ip;
                        let src_port = udp.src_port;
                        let dst_port = udp.dst_port;
                        let payload = udp.payload.to_vec();
                        let s = shared_reader.clone();
                        rt_reader.spawn(async move {
                            if let Ok(ans) = forward_dns_query(tor_dns_port, &payload).await {
                                let reply = build_ipv4_udp_reply(dst_ip, dst_port, src_ip, src_port, &ans);
                                s.send_packet(&reply);
                            }
                        });
                    } else {
                        counters_reader.udp_dropped.fetch_add(1, Ordering::Relaxed);
                    }
                } else {
                    counters_reader.udp_dropped.fetch_add(1, Ordering::Relaxed);
                }
            } else if proto == 6 {
                let _ = tcp_pkt_tx.send(pkt);
            }
        }
    });

    // smoltcp driver thread
    let shared_smol = shared.clone();
    let stop_smol = stop_flag.clone();
    let smol_thread = std::thread::spawn(move || {
        run_smoltcp_loop(
            shared_smol,
            stop_smol,
            tcp_pkt_rx,
            tor_socks_port,
            phys_if,
            split_cfg,
            allow_tailscale,
            kill_switch_engaged,
            counters,
            tokio_handle,
        );
    });

    Ok(TunHandle {
        luid: luid_val,
        stop_flag,
        threads: vec![reader_thread, smol_thread],
    })
}

fn run_smoltcp_loop(
    shared: Arc<SharedSession>,
    stop_flag: Arc<AtomicBool>,
    tcp_pkt_rx: std::sync::mpsc::Receiver<Vec<u8>>,
    tor_socks_port: u16,
    phys_if: Arc<AtomicU32>,
    split_cfg: Arc<RwLock<SplitTunnelConfig>>,
    allow_tailscale: Arc<AtomicBool>,
    kill_switch_engaged: Arc<AtomicBool>,
    counters: Arc<AtomicCounters>,
    tokio_handle: tokio::runtime::Handle,
) {
    let mut device = VirtualDevice::new();
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = 0x51a0_2026;
    let mut iface = Interface::new(config, &mut device, Instant::now());
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::v4(10, 66, 0, 1), 24));
    });
    let _ = iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(10, 66, 0, 1));

    let mut sockets = SocketSet::new(vec![]);
    let mut flows: HashMap<FlowKey, FlowRelay> = HashMap::new();

    while !stop_flag.load(Ordering::Relaxed) {
        let mut received_any = false;
        while let Ok(pkt) = tcp_pkt_rx.try_recv() {
            received_any = true;
            if let Some((key, is_syn)) = inspect_tcp_packet(&pkt) {
                if is_syn && !flows.contains_key(&key) {
                    let app = resolve_process_by_tcp_port(Ipv4Addr::from(key.src_ip), key.src_port);
                    let mut decision = {
                        let cfg = split_cfg.read().unwrap();
                        decide_route(app.as_deref(), &cfg)
                    };
                    if allow_tailscale.load(Ordering::Relaxed) && is_tailscale_process(app.as_deref()) {
                        let norm = app
                            .as_deref()
                            .map(normalize_app_name)
                            .unwrap_or_else(|| "tailscaled.exe".to_string());
                        decision = RouteAction::DirectPhysical(norm);
                    }

                    if matches!(decision, RouteAction::TorIsolated(_))
                        && kill_switch_engaged.load(Ordering::Relaxed)
                    {
                        continue;
                    }

                    let mut sock = tcp::Socket::new(
                        tcp::SocketBuffer::new(vec![0; 65536]),
                        tcp::SocketBuffer::new(vec![0; 65536]),
                    );
                    let listen_ep = (IpAddress::Ipv4(Ipv4Address::from_bytes(&key.dst_ip)), key.dst_port);
                    if sock.listen(listen_ep).is_ok() {
                        let handle = sockets.add(sock);
                        let (to_up_tx, to_up_rx) = mpsc::channel::<Vec<u8>>(64);
                        let (from_up_tx, from_up_rx) = mpsc::channel::<Vec<u8>>(64);

                        match decision {
                            RouteAction::TorIsolated(app_name) => {
                                counters.tcp_tor_streams.fetch_add(1, Ordering::Relaxed);
                                tokio_handle.spawn(relay_via_tor_socks5(
                                    tor_socks_port,
                                    Ipv4Addr::from(key.dst_ip),
                                    key.dst_port,
                                    app_name,
                                    to_up_rx,
                                    from_up_tx,
                                ));
                            }
                            RouteAction::DirectPhysical(_) => {
                                counters.tcp_direct_streams.fetch_add(1, Ordering::Relaxed);
                                let p_if = phys_if.load(Ordering::Relaxed);
                                tokio_handle.spawn(relay_direct(
                                    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(key.dst_ip), key.dst_port)),
                                    p_if,
                                    to_up_rx,
                                    from_up_tx,
                                ));
                            }
                        }

                        flows.insert(
                            key,
                            FlowRelay {
                                handle,
                                to_upstream: to_up_tx,
                                from_upstream: from_up_rx,
                                pending_rx: None,
                                pending_tx: Vec::new(),
                                pending_tx_off: 0,
                                upstream_closed: false,
                                half_closed: false,
                            },
                        );
                    }
                }
                device.rx.push_back(pkt);
            }
        }

        let _ = iface.poll(Instant::now(), &mut device, &mut sockets);
        while let Some(tx_pkt) = device.tx.pop_front() {
            shared.send_packet(&tx_pkt);
        }

        let mut dead_keys = Vec::new();
        for (key, flow) in flows.iter_mut() {
            let sock = sockets.get_mut::<tcp::Socket>(flow.handle);

            // smoltcp -> upstream (apply TCP backpressure via pending_rx instead of aborting on Full)
            if let Some(pending) = flow.pending_rx.take() {
                match flow.to_upstream.try_send(pending) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(buf)) => {
                        flow.pending_rx = Some(buf);
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        sock.abort();
                    }
                }
            }
            if flow.pending_rx.is_none() && sock.can_recv() {
                let mut tmp = Vec::new();
                let _ = sock.recv(|buf| {
                    tmp.extend_from_slice(buf);
                    (buf.len(), ())
                });
                if !tmp.is_empty() {
                    match flow.to_upstream.try_send(tmp) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(buf)) => {
                            flow.pending_rx = Some(buf);
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            sock.abort();
                        }
                    }
                }
            }

            // upstream -> smoltcp (preserve unsent remainder across partial send_slice writes)
            while sock.can_send() {
                if flow.pending_tx_off >= flow.pending_tx.len() {
                    flow.pending_tx.clear();
                    flow.pending_tx_off = 0;
                    match flow.from_upstream.try_recv() {
                        Ok(chunk) => {
                            if chunk.is_empty() {
                                continue;
                            }
                            flow.pending_tx = chunk;
                        }
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            flow.upstream_closed = true;
                            break;
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                    }
                }

                if !flush_pending_tx(&mut flow.pending_tx, &mut flow.pending_tx_off, |slice| {
                    sock.send_slice(slice).ok()
                }) {
                    break;
                }
            }

            if flow.upstream_closed
                && flow.pending_tx_off >= flow.pending_tx.len()
                && !flow.half_closed
            {
                sock.close();
                flow.half_closed = true;
            }

            if sock.state() == tcp::State::Closed {
                dead_keys.push(*key);
            }
        }

        for k in dead_keys {
            if let Some(f) = flows.remove(&k) {
                sockets.remove(f.handle);
            }
        }

        if !received_any {
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }
}

fn inspect_tcp_packet(pkt: &[u8]) -> Option<(FlowKey, bool)> {
    if pkt.len() < 40 || (pkt[0] >> 4) != 4 || pkt[9] != 6 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 20 {
        return None;
    }
    let tcp = &pkt[ihl..];
    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    let flags = tcp[13];
    let is_syn = (flags & 0x02) != 0 && (flags & 0x10) == 0;
    Some((
        FlowKey {
            src_ip: [pkt[12], pkt[13], pkt[14], pkt[15]],
            src_port,
            dst_ip: [pkt[16], pkt[17], pkt[18], pkt[19]],
            dst_port,
        },
        is_syn,
    ))
}

async fn relay_via_tor_socks5(
    tor_socks_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    app_name: String,
    mut to_up_rx: mpsc::Receiver<Vec<u8>>,
    from_up_tx: mpsc::Sender<Vec<u8>>,
) {
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", tor_socks_port)).await else {
        return;
    };

    // Use username=app_name to trigger Tor IsolateSOCKSAuth per-app circuit isolation
    let user_bytes = app_name.as_bytes();
    let ulen = user_bytes.len().min(250);
    if stream.write_all(&[0x05, 0x01, 0x02]).await.is_err() {
        return;
    }
    let mut method_rep = [0u8; 2];
    if stream.read_exact(&mut method_rep).await.is_err() || method_rep != [0x05, 0x02] {
        return;
    }

    let pass = b"anonsurf";
    let mut auth = Vec::with_capacity(3 + ulen + pass.len());
    auth.push(0x01);
    auth.push(ulen as u8);
    auth.extend_from_slice(&user_bytes[..ulen]);
    auth.push(pass.len() as u8);
    auth.extend_from_slice(pass);
    if stream.write_all(&auth).await.is_err() {
        return;
    }
    let mut auth_rep = [0u8; 2];
    if stream.read_exact(&mut auth_rep).await.is_err() || auth_rep[1] != 0x00 {
        return;
    }

    let mut req = Vec::with_capacity(10);
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x01]);
    req.extend_from_slice(&dst_ip.octets());
    req.extend_from_slice(&dst_port.to_be_bytes());
    if stream.write_all(&req).await.is_err() {
        return;
    }
    let mut conn_hdr = [0u8; 4];
    if stream.read_exact(&mut conn_hdr).await.is_err() || conn_hdr[1] != 0x00 {
        return;
    }
    match conn_hdr[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            if stream.read_exact(&mut rest).await.is_err() {
                return;
            }
        }
        0x03 => {
            let Ok(dlen) = stream.read_u8().await else {
                return;
            };
            let mut rest = vec![0u8; dlen as usize + 2];
            if stream.read_exact(&mut rest).await.is_err() {
                return;
            }
        }
        0x04 => {
            let mut rest = [0u8; 18];
            if stream.read_exact(&mut rest).await.is_err() {
                return;
            }
        }
        _ => return,
    }

    pump_stream(stream, &mut to_up_rx, &from_up_tx).await;
}

async fn relay_direct(
    dst: SocketAddr,
    phys_if: u32,
    mut to_up_rx: mpsc::Receiver<Vec<u8>>,
    from_up_tx: mpsc::Sender<Vec<u8>>,
) {
    let Ok(stream) = connect_direct_via_physical(dst, phys_if).await else {
        return;
    };
    pump_stream(stream, &mut to_up_rx, &from_up_tx).await;
}

async fn pump_stream(
    mut stream: TcpStream,
    to_up_rx: &mut mpsc::Receiver<Vec<u8>>,
    from_up_tx: &mpsc::Sender<Vec<u8>>,
) {
    let (mut rd, mut wr) = stream.split();
    let mut buf = [0u8; 16384];
    loop {
        tokio::select! {
            msg = to_up_rx.recv() => {
                match msg {
                    Some(data) => {
                        if wr.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
            n = rd.read(&mut buf) => {
                match n {
                    Ok(0) | Err(_) => break,
                    Ok(k) => {
                        if from_up_tx.send(buf[..k].to_vec()).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    }
}

fn configure_wintun_network(luid: NET_LUID_LH) -> Result<(), String> {
    // 1. Assign 10.66.0.2/24 to Wintun adapter
    let mut ip_row: MIB_UNICASTIPADDRESS_ROW = unsafe { std::mem::zeroed() };
    unsafe {
        InitializeUnicastIpAddressEntry(&mut ip_row);
    }
    ip_row.InterfaceLuid = luid;
    ip_row.Address.Ipv4.sin_family = AF_INET;
    ip_row.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes([10, 66, 0, 2]);
    ip_row.OnLinkPrefixLength = 24;
    ip_row.PrefixOrigin = IpPrefixOriginManual;
    ip_row.SuffixOrigin = IpSuffixOriginManual;
    ip_row.DadState = 4; // IpDadStatePreferred

    let rc = unsafe { CreateUnicastIpAddressEntry(&ip_row) };
    if rc != NO_ERROR && rc != 5010 /* ERROR_OBJECT_ALREADY_EXISTS */ && rc != 0x80071392 {
        return Err(format!("CreateUnicastIpAddressEntry failed: 0x{rc:08x}"));
    }

    // 2. Add on-link split default routes (0.0.0.0/1, 128.0.0.0/1) and .onion Automap range (10.192.0.0/10)
    add_v4_route(luid, [0, 0, 0, 0], 1, [0, 0, 0, 0], 5)?;
    add_v4_route(luid, [128, 0, 0, 0], 1, [0, 0, 0, 0], 5)?;
    add_v4_route(luid, [10, 192, 0, 0], 10, [0, 0, 0, 0], 5)?;

    // 3. Configure Wintun DNS server to 10.66.0.1
    let _ = Command::new("netsh")
        .args([
            "interface",
            "ipv4",
            "set",
            "dnsservers",
            "name=AnonSurf Tor Tunnel",
            "source=static",
            "address=10.66.0.1",
            "validate=no",
        ])
        .output();

    Ok(())
}

fn add_v4_route(
    luid: NET_LUID_LH,
    prefix: [u8; 4],
    prefix_len: u8,
    next_hop: [u8; 4],
    metric: u32,
) -> Result<(), String> {
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    unsafe {
        InitializeIpForwardEntry(&mut row);
    }
    row.InterfaceLuid = luid;
    row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
    row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(prefix);
    row.DestinationPrefix.PrefixLength = prefix_len;
    row.NextHop.Ipv4.sin_family = AF_INET;
    row.NextHop.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(next_hop);
    row.Metric = metric;

    let rc = unsafe { CreateIpForwardEntry2(&row) };
    if rc != NO_ERROR && rc != 5010 && rc != 0x80071392 {
        return Err(format!("CreateIpForwardEntry2 failed: 0x{rc:08x}"));
    }
    Ok(())
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_tailscale_binaries_case_insensitively() {
        assert!(is_tailscale_process(Some("C:\\Program Files\\Tailscale\\tailscaled.exe")));
        assert!(is_tailscale_process(Some("Tailscale-IPN.exe")));
        assert!(!is_tailscale_process(Some("curl.exe")));
        assert!(!is_tailscale_process(None));
    }

    #[test]
    fn flushes_partial_tx_chunks_without_data_loss() {
        let mut pending = b"hello world!".to_vec();
        let mut off = 0;
        let mut sent = Vec::new();

        // Simulate partial socket send capacity of 5 bytes at a time until drained
        assert!(flush_pending_tx(&mut pending, &mut off, |slice| {
            let take = slice.len().min(5);
            sent.extend_from_slice(&slice[..take]);
            Some(take)
        }));
        assert_eq!(&sent, b"hello world!");
        assert!(pending.is_empty());
        assert_eq!(off, 0);

        let mut pending2 = b"abcdef".to_vec();
        let mut off2 = 0;
        let mut calls = 0;
        let ok = flush_pending_tx(&mut pending2, &mut off2, |_slice| {
            calls += 1;
            if calls == 1 {
                Some(2)
            } else {
                Some(0)
            }
        });
        assert!(!ok);
        assert_eq!(&pending2[off2..], b"cdef");
    }
}

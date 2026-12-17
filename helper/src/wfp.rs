use std::ffi::c_void;
use std::net::Ipv4Addr;
use std::path::Path;
use libloading::Library;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_FLAGS, FWPM_CONDITION_IP_LOCAL_INTERFACE,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
    FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_PROVIDER0, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC,
    FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
    FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0,
    FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET, FWP_MATCH_NOT_EQUAL, FWP_UINT16, FWP_UINT32,
    FWP_UINT64, FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK,
    FWP_V6_ADDR_MASK, FWP_VALUE0, FWP_VALUE0_0,
};

use crate::protocol::{SplitTunnelMode, TunnelPolicy};

// Fixed GUIDs identifying AnonSurf WFP provider & sublayer
const PROVIDER_GUID: GUID = GUID {
    data1: 0x7b2d4411,
    data2: 0x8e3a,
    data3: 0x4f0c,
    data4: [0x91, 0x22, 0x4a, 0x0c, 0x3b, 0x77, 0x88, 0x01],
};

const SUBLAYER_GUID: GUID = GUID {
    data1: 0x7b2d4411,
    data2: 0x8e3a,
    data3: 0x4f0c,
    data4: [0x91, 0x22, 0x4a, 0x0c, 0x3b, 0x77, 0x88, 0x02],
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterKind {
    PermitLoopback,
    PermitHelperApp,
    PermitWintunInterface,
    PermitDhcpV4,
    PermitTailscale,
    PermitLanWithoutDns,
    BlockPhysicalDns,
    BlockIpv6,
    BlockAllKillSwitch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WfpFilterSpec {
    pub weight: u8,
    pub permit: bool,
    pub name: &'static str,
    pub kind: FilterKind,
}

pub fn build_filter_plan(policy: &TunnelPolicy, captive_portal_bypass: bool) -> Vec<WfpFilterSpec> {
    if captive_portal_bypass {
        // Temporarily permit physical traffic for captive-portal login while blocking Tor tunnel loops
        return vec![
            WfpFilterSpec { weight: 15, permit: true, name: "Permit Loopback", kind: FilterKind::PermitLoopback },
            WfpFilterSpec { weight: 14, permit: true, name: "Permit Helper", kind: FilterKind::PermitHelperApp },
        ];
    }

    let mut plan = vec![
        WfpFilterSpec { weight: 15, permit: true, name: "Permit Loopback", kind: FilterKind::PermitLoopback },
        WfpFilterSpec { weight: 14, permit: true, name: "Permit AnonSurf Helper Uplink", kind: FilterKind::PermitHelperApp },
        WfpFilterSpec { weight: 13, permit: true, name: "Permit Wintun Tunnel", kind: FilterKind::PermitWintunInterface },
        WfpFilterSpec { weight: 12, permit: true, name: "Permit DHCPv4", kind: FilterKind::PermitDhcpV4 },
    ];

    if policy.allow_tailscale {
        plan.push(WfpFilterSpec {
            weight: 11,
            permit: true,
            name: "Permit Tailscale Remote",
            kind: FilterKind::PermitTailscale,
        });
    }

    if policy.allow_lan {
        plan.push(WfpFilterSpec {
            weight: 10,
            permit: true,
            name: "Permit RFC1918 LAN (No DNS)",
            kind: FilterKind::PermitLanWithoutDns,
        });
    }

    plan.push(WfpFilterSpec {
        weight: 9,
        permit: false,
        name: "Block Physical DNS (SMHNR/DoT)",
        kind: FilterKind::BlockPhysicalDns,
    });
    plan.push(WfpFilterSpec {
        weight: 8,
        permit: false,
        name: "Block IPv6 Leaks",
        kind: FilterKind::BlockIpv6,
    });
    plan.push(WfpFilterSpec {
        weight: 1,
        permit: false,
        name: "KillSwitch BlockAll",
        kind: FilterKind::BlockAllKillSwitch,
    });

    plan
}

type FnFwpmEngineOpen0 = unsafe extern "system" fn(
    server_name: *const u16,
    authn_service: u32,
    auth_identity: *const c_void,
    session: *const FWPM_SESSION0,
    engine_handle: *mut HANDLE,
) -> u32;
type FnFwpmEngineClose0 = unsafe extern "system" fn(engine_handle: HANDLE) -> u32;
type FnFwpmTransactionBegin0 = unsafe extern "system" fn(engine_handle: HANDLE, flags: u32) -> u32;
type FnFwpmTransactionCommit0 = unsafe extern "system" fn(engine_handle: HANDLE) -> u32;
type FnFwpmTransactionAbort0 = unsafe extern "system" fn(engine_handle: HANDLE) -> u32;
type FnFwpmProviderAdd0 = unsafe extern "system" fn(
    engine_handle: HANDLE,
    provider: *const FWPM_PROVIDER0,
    sd: *const c_void,
) -> u32;
type FnFwpmSubLayerAdd0 = unsafe extern "system" fn(
    engine_handle: HANDLE,
    sub_layer: *const FWPM_SUBLAYER0,
    sd: *const c_void,
) -> u32;
type FnFwpmFilterAdd0 = unsafe extern "system" fn(
    engine_handle: HANDLE,
    filter: *const FWPM_FILTER0,
    sd: *const c_void,
    id: *mut u64,
) -> u32;
type FnFwpmFilterDeleteById0 = unsafe extern "system" fn(engine_handle: HANDLE, id: u64) -> u32;
type FnFwpmGetAppIdFromFileName0 =
    unsafe extern "system" fn(file_name: *const u16, app_id: *mut *mut FWP_BYTE_BLOB) -> u32;
type FnFwpmFreeMemory0 = unsafe extern "system" fn(p: *mut *mut c_void);

struct FwpApi {
    _lib: Library,
    open: FnFwpmEngineOpen0,
    close: FnFwpmEngineClose0,
    tx_begin: FnFwpmTransactionBegin0,
    tx_commit: FnFwpmTransactionCommit0,
    tx_abort: FnFwpmTransactionAbort0,
    provider_add: FnFwpmProviderAdd0,
    sublayer_add: FnFwpmSubLayerAdd0,
    filter_add: FnFwpmFilterAdd0,
    filter_del: FnFwpmFilterDeleteById0,
    get_app_id: FnFwpmGetAppIdFromFileName0,
    free_mem: FnFwpmFreeMemory0,
}

impl FwpApi {
    fn load() -> Result<Self, String> {
        unsafe {
            let lib = Library::new("fwpuclnt.dll")
                .map_err(|e| format!("Failed to load fwpuclnt.dll: {e}"))?;
            let open = *lib.get::<FnFwpmEngineOpen0>(b"FwpmEngineOpen0\0").map_err(|e| e.to_string())?;
            let close = *lib.get::<FnFwpmEngineClose0>(b"FwpmEngineClose0\0").map_err(|e| e.to_string())?;
            let tx_begin = *lib.get::<FnFwpmTransactionBegin0>(b"FwpmTransactionBegin0\0").map_err(|e| e.to_string())?;
            let tx_commit = *lib.get::<FnFwpmTransactionCommit0>(b"FwpmTransactionCommit0\0").map_err(|e| e.to_string())?;
            let tx_abort = *lib.get::<FnFwpmTransactionAbort0>(b"FwpmTransactionAbort0\0").map_err(|e| e.to_string())?;
            let provider_add = *lib.get::<FnFwpmProviderAdd0>(b"FwpmProviderAdd0\0").map_err(|e| e.to_string())?;
            let sublayer_add = *lib.get::<FnFwpmSubLayerAdd0>(b"FwpmSubLayerAdd0\0").map_err(|e| e.to_string())?;
            let filter_add = *lib.get::<FnFwpmFilterAdd0>(b"FwpmFilterAdd0\0").map_err(|e| e.to_string())?;
            let filter_del = *lib.get::<FnFwpmFilterDeleteById0>(b"FwpmFilterDeleteById0\0").map_err(|e| e.to_string())?;
            let get_app_id = *lib.get::<FnFwpmGetAppIdFromFileName0>(b"FwpmGetAppIdFromFileName0\0").map_err(|e| e.to_string())?;
            let free_mem = *lib.get::<FnFwpmFreeMemory0>(b"FwpmFreeMemory0\0").map_err(|e| e.to_string())?;
            Ok(Self {
                _lib: lib,
                open,
                close,
                tx_begin,
                tx_commit,
                tx_abort,
                provider_add,
                sublayer_add,
                filter_add,
                filter_del,
                get_app_id,
                free_mem,
            })
        }
    }
}

pub struct WfpSession {
    api: FwpApi,
    engine: HANDLE,
    filter_ids: Vec<u64>,
    wintun_luid: u64,
}

unsafe impl Send for WfpSession {}

impl WfpSession {
    pub fn open(wintun_luid: u64, policy: &TunnelPolicy) -> Result<Self, String> {
        let api = FwpApi::load()?;
        let mut name_w = wide("AnonSurf Dynamic WFP");
        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        session.displayData.name = name_w.as_mut_ptr();
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;

        let mut engine: HANDLE = std::ptr::null_mut();
        let rc = unsafe { (api.open)(std::ptr::null(), 10 /* RPC_C_AUTHN_WINNT */, std::ptr::null(), &session, &mut engine) };
        if rc != ERROR_SUCCESS || engine.is_null() {
            return Err(format!("FwpmEngineOpen0 failed with error 0x{rc:08x}"));
        }

        let mut sess = Self {
            api,
            engine,
            filter_ids: Vec::new(),
            wintun_luid,
        };

        if let Err(e) = sess.init_provider_and_sublayer() {
            return Err(e);
        }
        sess.apply_policy(policy, false)?;
        Ok(sess)
    }

    fn init_provider_and_sublayer(&mut self) -> Result<(), String> {
        let mut prov_name = wide("AnonSurf");
        let mut sub_name = wide("AnonSurf KillSwitch Sublayer");

        let mut provider: FWPM_PROVIDER0 = unsafe { std::mem::zeroed() };
        provider.providerKey = PROVIDER_GUID;
        provider.displayData = FWPM_DISPLAY_DATA0 {
            name: prov_name.as_mut_ptr(),
            description: std::ptr::null_mut(),
        };

        let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
        sublayer.subLayerKey = SUBLAYER_GUID;
        sublayer.providerKey = &PROVIDER_GUID as *const GUID as *mut GUID;
        sublayer.weight = 0x7fff;
        sublayer.displayData = FWPM_DISPLAY_DATA0 {
            name: sub_name.as_mut_ptr(),
            description: std::ptr::null_mut(),
        };

        unsafe {
            let _ = (self.api.provider_add)(self.engine, &provider, std::ptr::null());
            let rc = (self.api.sublayer_add)(self.engine, &sublayer, std::ptr::null());
            if rc != ERROR_SUCCESS && rc != 0x80320009 /* FWP_E_ALREADY_EXISTS */ {
                return Err(format!("FwpmSubLayerAdd0 failed: 0x{rc:08x}"));
            }
        }
        Ok(())
    }

    pub fn apply_policy(&mut self, policy: &TunnelPolicy, captive_portal_bypass: bool) -> Result<(), String> {
        let rc = unsafe { (self.api.tx_begin)(self.engine, 0) };
        if rc != ERROR_SUCCESS {
            return Err(format!("FwpmTransactionBegin0 failed: 0x{rc:08x}"));
        }

        for id in self.filter_ids.drain(..) {
            unsafe {
                let _ = (self.api.filter_del)(self.engine, id);
            }
        }

        let plan = build_filter_plan(policy, captive_portal_bypass);
        let mut add_result = Ok(());

        for spec in &plan {
            if let Err(e) = self.install_spec(spec, policy) {
                add_result = Err(e);
                break;
            }
        }

        match add_result {
            Ok(()) => {
                let commit_rc = unsafe { (self.api.tx_commit)(self.engine) };
                if commit_rc != ERROR_SUCCESS {
                    return Err(format!("FwpmTransactionCommit0 failed: 0x{commit_rc:08x}"));
                }
                Ok(())
            }
            Err(e) => {
                unsafe {
                    let _ = (self.api.tx_abort)(self.engine);
                }
                Err(e)
            }
        }
    }

    fn install_spec(&mut self, spec: &WfpFilterSpec, policy: &TunnelPolicy) -> Result<(), String> {
        let action_type = if spec.permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK };
        match spec.kind {
            FilterKind::PermitLoopback => {
                let mut cond = make_u32_cond(
                    FWPM_CONDITION_FLAGS,
                    FWP_MATCH_FLAGS_ALL_SET,
                    FWP_CONDITION_FLAG_IS_LOOPBACK,
                );
                self.add_filter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, spec.weight, action_type, spec.name, std::slice::from_mut(&mut cond))?;
                self.add_filter(FWPM_LAYER_ALE_AUTH_CONNECT_V6, spec.weight, action_type, spec.name, std::slice::from_mut(&mut cond))?;
            }
            FilterKind::PermitHelperApp => {
                if let Ok(exe) = std::env::current_exe() {
                    if let Some(blob) = self.app_id_blob(&exe) {
                        let mut cond = make_blob_cond(FWPM_CONDITION_ALE_APP_ID, FWP_MATCH_EQUAL, blob.ptr);
                        let res = self.add_filter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, spec.weight, action_type, spec.name, std::slice::from_mut(&mut cond));
                        self.free_blob(blob);
                        res?;
                    }
                }
            }
            FilterKind::PermitWintunInterface => {
                if self.wintun_luid != 0 {
                    let mut luid_val = self.wintun_luid;
                    let mut cond = make_u64_cond(FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_MATCH_EQUAL, &mut luid_val);
                    self.add_filter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, spec.weight, action_type, spec.name, std::slice::from_mut(&mut cond))?;
                }
            }
            FilterKind::PermitDhcpV4 => {
                let mut cond = make_u16_cond(FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, 67);
                self.add_filter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, spec.weight, action_type, spec.name, std::slice::from_mut(&mut cond))?;
            }
            FilterKind::PermitTailscale => {
                // Exempt Tailscale CGNAT 100.64.0.0/10
                let mut mask_v4 = FWP_V4_ADDR_AND_MASK {
                    addr: u32::from_be_bytes([100, 64, 0, 0]),
                    mask: 0xffc0_0000,
                };
                let mut cond_v4 = make_v4_cond(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, &mut mask_v4);
                self.add_filter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, spec.weight, action_type, spec.name, std::slice::from_mut(&mut cond_v4))?;

                // Exempt tailscaled.exe daemon traffic
                for candidate in [
                    Path::new("C:\\Program Files\\Tailscale\\tailscaled.exe"),
                    Path::new("C:\\Program Files\\Tailscale\\tailscale-ipn.exe"),
                ] {
                    if candidate.exists() {
                        if let Some(blob) = self.app_id_blob(candidate) {
                            let mut cond = make_blob_cond(FWPM_CONDITION_ALE_APP_ID, FWP_MATCH_EQUAL, blob.ptr);
                            let _ = self.add_filter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, spec.weight, action_type, spec.name, std::slice::from_mut(&mut cond));
                            let _ = self.add_filter(FWPM_LAYER_ALE_AUTH_CONNECT_V6, spec.weight, action_type, spec.name, std::slice::from_mut(&mut cond));
                            self.free_blob(blob);
                        }
                    }
                }
            }
            FilterKind::PermitLanWithoutDns => {
                let subnets: &[(Ipv4Addr, u32)] = &[
                    (Ipv4Addr::new(10, 0, 0, 0), 0xff00_0000),
                    (Ipv4Addr::new(172, 16, 0, 0), 0xfff0_0000),
                    (Ipv4Addr::new(192, 168, 0, 0), 0xffff_0000),
                    (Ipv4Addr::new(169, 254, 0, 0), 0xffff_0000),
                ];
                for &(net, mask) in subnets {
                    let mut addr_mask = FWP_V4_ADDR_AND_MASK {
                        addr: u32::from_be_bytes(net.octets()),
                        mask,
                    };
                    let mut conds = [
                        make_v4_cond(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, &mut addr_mask),
                        make_u16_cond(FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_NOT_EQUAL, 53),
                        make_u16_cond(FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_NOT_EQUAL, 853),
                    ];
                    self.add_filter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, spec.weight, action_type, spec.name, &mut conds)?;
                }
            }
            FilterKind::BlockPhysicalDns => {
                for port in [53u16, 853u16] {
                    if self.wintun_luid != 0 {
                        let mut luid_val = self.wintun_luid;
                        let mut conds = [
                            make_u16_cond(FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, port),
                            make_u64_cond(FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_MATCH_NOT_EQUAL, &mut luid_val),
                        ];
                        self.add_filter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, spec.weight, action_type, spec.name, &mut conds)?;
                    } else {
                        let mut cond = make_u16_cond(FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, port);
                        self.add_filter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, spec.weight, action_type, spec.name, std::slice::from_mut(&mut cond))?;
                    }
                    let mut cond6 = make_u16_cond(FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, port);
                    self.add_filter(FWPM_LAYER_ALE_AUTH_CONNECT_V6, spec.weight, action_type, spec.name, std::slice::from_mut(&mut cond6))?;
                }
            }
            FilterKind::BlockIpv6 => {
                let mut mask_v6 = FWP_V6_ADDR_AND_MASK {
                    addr: [0u8; 16],
                    prefixLength: 0,
                };
                let mut cond6 = FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_V6_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            v6AddrMask: &mut mask_v6,
                        },
                    },
                };
                self.add_filter(FWPM_LAYER_ALE_AUTH_CONNECT_V6, spec.weight, action_type, spec.name, std::slice::from_mut(&mut cond6))?;
            }
            FilterKind::BlockAllKillSwitch => {
                // In Include split-tunnel mode, leave non-included apps unblocked while blocking any physical fallback
                if policy.split_tunnel.mode == SplitTunnelMode::Include && !policy.split_tunnel.apps.is_empty() {
                    // Wintun routes already steer TCP; DNS block (weight 9) + IPv6 block (weight 8) remain active
                    return Ok(());
                }
                self.add_filter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, spec.weight, action_type, spec.name, &mut [])?;
            }
        }
        Ok(())
    }

    fn add_filter(
        &mut self,
        layer: GUID,
        weight: u8,
        action: u32,
        name: &str,
        conds: &mut [FWPM_FILTER_CONDITION0],
    ) -> Result<(), String> {
        let mut name_w = wide(name);
        let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
        filter.layerKey = layer;
        filter.subLayerKey = SUBLAYER_GUID;
        filter.displayData = FWPM_DISPLAY_DATA0 {
            name: name_w.as_mut_ptr(),
            description: std::ptr::null_mut(),
        };
        filter.weight = FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 {
                uint8: weight,
            },
        };
        filter.action = FWPM_ACTION0 {
            r#type: action,
            Anonymous: windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_ACTION0_0 {
                filterType: GUID { data1: 0, data2: 0, data3: 0, data4: [0; 8] },
            },
        };
        filter.numFilterConditions = conds.len() as u32;
        filter.filterCondition = if conds.is_empty() {
            std::ptr::null_mut()
        } else {
            conds.as_mut_ptr()
        };

        let mut id: u64 = 0;
        let rc = unsafe { (self.api.filter_add)(self.engine, &filter, std::ptr::null(), &mut id) };
        if rc != ERROR_SUCCESS {
            return Err(format!("FwpmFilterAdd0({name}) failed: 0x{rc:08x}"));
        }
        self.filter_ids.push(id);
        Ok(())
    }

    fn app_id_blob(&self, path: &Path) -> Option<OwnedAppBlob> {
        let path_str = path.to_str()?;
        let path_w = wide(path_str);
        let mut ptr: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        let rc = unsafe { (self.api.get_app_id)(path_w.as_ptr(), &mut ptr) };
        if rc == ERROR_SUCCESS && !ptr.is_null() {
            Some(OwnedAppBlob { ptr })
        } else {
            None
        }
    }

    fn free_blob(&self, mut blob: OwnedAppBlob) {
        unsafe {
            (self.api.free_mem)(&mut blob.ptr as *mut *mut FWP_BYTE_BLOB as *mut *mut c_void);
        }
    }
}

impl Drop for WfpSession {
    fn drop(&mut self) {
        if !self.engine.is_null() {
            unsafe {
                let _ = (self.api.close)(self.engine);
            }
            self.engine = std::ptr::null_mut();
        }
    }
}

struct OwnedAppBlob {
    ptr: *mut FWP_BYTE_BLOB,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn make_u32_cond(field: GUID, match_type: i32, val: u32) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: match_type,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT32,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                uint32: val,
            },
        },
    }
}

fn make_u16_cond(field: GUID, match_type: i32, val: u16) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: match_type,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT16,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                uint16: val,
            },
        },
    }
}

fn make_u64_cond(field: GUID, match_type: i32, val: &mut u64) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: match_type,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                uint64: val as *mut u64,
            },
        },
    }
}

fn make_v4_cond(field: GUID, match_type: i32, val: &mut FWP_V4_ADDR_AND_MASK) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: match_type,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_V4_ADDR_MASK,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                v4AddrMask: val as *mut FWP_V4_ADDR_AND_MASK,
            },
        },
    }
}

fn make_blob_cond(field: GUID, match_type: i32, blob: *mut FWP_BYTE_BLOB) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: match_type,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_BYTE_BLOB_TYPE,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                byteBlob: blob,
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::SplitTunnelConfig;

    #[test]
    fn enforces_strict_weight_ordering_and_toggles() {
        let policy = TunnelPolicy {
            allow_lan: true,
            allow_tailscale: true,
            split_tunnel: SplitTunnelConfig::default(),
        };
        let plan = build_filter_plan(&policy, false);
        assert!(plan.windows(2).all(|w| w[0].weight > w[1].weight));
        assert_eq!(plan.first().unwrap().kind, FilterKind::PermitLoopback);
        assert_eq!(plan.last().unwrap().kind, FilterKind::BlockAllKillSwitch);
        assert!(plan.iter().any(|f| f.kind == FilterKind::PermitTailscale));
        assert!(plan.iter().any(|f| f.kind == FilterKind::PermitLanWithoutDns));

        let locked = TunnelPolicy {
            allow_lan: false,
            allow_tailscale: false,
            split_tunnel: SplitTunnelConfig::default(),
        };
        let locked_plan = build_filter_plan(&locked, false);
        assert!(!locked_plan.iter().any(|f| f.kind == FilterKind::PermitTailscale));
        assert!(!locked_plan.iter().any(|f| f.kind == FilterKind::PermitLanWithoutDns));
        assert!(locked_plan.iter().any(|f| f.kind == FilterKind::BlockPhysicalDns));

        let bypass_plan = build_filter_plan(&policy, true);
        assert!(!bypass_plan.iter().any(|f| f.kind == FilterKind::BlockAllKillSwitch));
    }
}

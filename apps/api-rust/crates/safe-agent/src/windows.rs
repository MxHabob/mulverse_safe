//! WFP objects belong exclusively to a dynamic session. No persistent firewall edits.
use super::*;
use std::{
    ffi::c_void,
    os::windows::ffi::OsStrExt,
    ptr::{null, null_mut},
};
use windows_sys::{
    Win32::{
        Foundation::HANDLE,
        NetworkManagement::WindowsFilteringPlatform::*,
        System::{Rpc::RPC_C_AUTHN_WINNT, Services::*},
    },
    core::GUID,
};

fn check(code: u32) -> Result<(), ()> {
    if code == 0 { Ok(()) } else { Err(()) }
}
fn wide(name: &str) -> Vec<u16> {
    name.encode_utf16().chain([0]).collect()
}
fn condition(
    field: GUID,
    op: FWP_MATCH_TYPE,
    kind: FWP_DATA_TYPE,
    value: FWP_CONDITION_VALUE0_0,
) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: op,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: kind,
            Anonymous: value,
        },
    }
}

struct Session {
    handle: HANDLE,
    sublayer: GUID,
    ids: Vec<u64>,
    management: SocketAddr,
}

impl Session {
    fn new(management: SocketAddr) -> Self {
        Self {
            handle: null_mut(),
            sublayer: GUID::from_u128(Uuid::new_v4().as_u128()),
            ids: vec![],
            management,
        }
    }

    fn block(&mut self, layer: GUID, extra: Option<FWPM_FILTER_CONDITION0>) -> Result<(), ()> {
        let mut name = wide("Mulverse Safe · Temporary network restriction");
        let mut conditions = vec![condition(
            FWPM_CONDITION_FLAGS,
            FWP_MATCH_FLAGS_NONE_SET,
            FWP_UINT32,
            FWP_CONDITION_VALUE0_0 {
                uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
            },
        )];
        conditions.extend(extra);
        let mut filter = FWPM_FILTER0 {
            layerKey: layer,
            subLayerKey: self.sublayer,
            filterCondition: conditions.as_mut_ptr(),
            numFilterConditions: conditions.len() as u32,
            ..Default::default()
        };
        filter.displayData.name = name.as_mut_ptr();
        filter.action.r#type = FWP_ACTION_BLOCK;
        let mut id = 0;
        // WFP copies filter data synchronously. All referenced buffers stay alive for this call.
        check(unsafe { FwpmFilterAdd0(self.handle, &filter, null_mut(), &mut id) })?;
        self.ids.push(id);
        Ok(())
    }

    fn address(&mut self, layer: GUID, op: FWP_MATCH_TYPE, address: IpAddr) -> Result<(), ()> {
        let mut bytes;
        let (kind, value) = match address {
            IpAddr::V4(v) => (
                FWP_UINT32,
                FWP_CONDITION_VALUE0_0 {
                    uint32: u32::from(v),
                },
            ),
            IpAddr::V6(v) => {
                bytes = FWP_BYTE_ARRAY16 {
                    byteArray16: v.octets(),
                };
                (
                    FWP_BYTE_ARRAY16_TYPE,
                    FWP_CONDITION_VALUE0_0 {
                        byteArray16: &mut bytes,
                    },
                )
            }
        };
        self.block(
            layer,
            Some(condition(FWPM_CONDITION_IP_REMOTE_ADDRESS, op, kind, value)),
        )
    }

    fn filters(&mut self, command: &Command) -> Result<(), ()> {
        let mut name = wide("Mulverse Safe · Response");
        let mut sublayer = FWPM_SUBLAYER0 {
            subLayerKey: self.sublayer,
            weight: 0x7000,
            ..Default::default()
        };
        sublayer.displayData.name = name.as_mut_ptr();
        check(unsafe { FwpmSubLayerAdd0(self.handle, &sublayer, null_mut()) })?;
        match command.action {
            Action::BlockIp => {
                let target: IpAddr = command
                    .destination_ip
                    .as_deref()
                    .ok_or(())?
                    .parse()
                    .map_err(|_| ())?;
                if target == self.management.ip() || !eligible_destination(target) {
                    return Err(());
                }
                let layer = if target.is_ipv4() {
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4
                } else {
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6
                };
                self.address(layer, FWP_MATCH_EQUAL, target)
            }
            Action::Isolate => {
                // Independent block filters implement OR across mismatches. Only the agent's
                // outbound TCP connection to the pinned management socket is excepted.
                let (management, other) = if self.management.is_ipv4() {
                    (
                        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    )
                } else {
                    (
                        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    )
                };
                for layer in [
                    other,
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                ] {
                    self.block(layer, None)?;
                }
                self.address(management, FWP_MATCH_NOT_EQUAL, self.management.ip())?;
                self.block(
                    management,
                    Some(condition(
                        FWPM_CONDITION_IP_PROTOCOL,
                        FWP_MATCH_NOT_EQUAL,
                        FWP_UINT8,
                        FWP_CONDITION_VALUE0_0 { uint8: 6 },
                    )),
                )?;
                self.block(
                    management,
                    Some(condition(
                        FWPM_CONDITION_IP_REMOTE_PORT,
                        FWP_MATCH_NOT_EQUAL,
                        FWP_UINT16,
                        FWP_CONDITION_VALUE0_0 {
                            uint16: self.management.port(),
                        },
                    )),
                )?;
                let path: Vec<_> = std::env::current_exe()
                    .map_err(|_| ())?
                    .as_os_str()
                    .encode_wide()
                    .chain([0])
                    .collect();
                let mut app = null_mut();
                check(unsafe { FwpmGetAppIdFromFileName0(path.as_ptr(), &mut app) })?;
                let result = self.block(
                    management,
                    Some(condition(
                        FWPM_CONDITION_ALE_APP_ID,
                        FWP_MATCH_NOT_EQUAL,
                        FWP_BYTE_BLOB_TYPE,
                        FWP_CONDITION_VALUE0_0 { byteBlob: app },
                    )),
                );
                unsafe { FwpmFreeMemory0((&mut app as *mut *mut FWP_BYTE_BLOB).cast()) };
                result
            }
            Action::Release => Err(()),
        }
    }
}

impl Firewall for Session {
    fn install(&mut self, command: &Command) -> Result<(), ()> {
        if !self.handle.is_null() {
            return Err(());
        }
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            txnWaitTimeoutInMSec: 2000,
            ..Default::default()
        };
        check(unsafe {
            FwpmEngineOpen0(
                null(),
                RPC_C_AUTHN_WINNT,
                null(),
                &session,
                &mut self.handle,
            )
        })?;
        check(unsafe { FwpmTransactionBegin0(self.handle, 0) })?;
        if self.filters(command).is_err() || unsafe { FwpmTransactionCommit0(self.handle) } != 0 {
            unsafe { FwpmTransactionAbort0(self.handle) };
            return Err(());
        }
        Ok(())
    }
    fn healthy(&self) -> bool {
        !self.handle.is_null()
            && !self.ids.is_empty()
            && self.ids.iter().all(|id| {
                let mut filter = null_mut();
                if unsafe { FwpmFilterGetById0(self.handle, *id, &mut filter) } != 0 {
                    return false;
                }
                unsafe { FwpmFreeMemory0((&mut filter as *mut *mut FWPM_FILTER0).cast()) };
                true
            })
    }
    fn clear(&mut self) -> Result<(), ()> {
        if !self.handle.is_null() {
            check(unsafe { FwpmEngineClose0(self.handle) })?;
            self.handle = null_mut();
        }
        self.ids.clear();
        Ok(())
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.clear();
    }
}

const NAME: &str = "MulverseSafeAgent";

unsafe extern "system" fn control(code: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    match code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            STOP.store(true, Ordering::Release);
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => 120,
    }
}

fn status(
    handle: SERVICE_STATUS_HANDLE,
    state: SERVICE_STATUS_CURRENT_STATE,
    exit: u32,
) -> Result<(), ()> {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: exit,
        dwWaitHint: if state == SERVICE_START_PENDING {
            10000
        } else {
            0
        },
        ..Default::default()
    };
    if unsafe { SetServiceStatus(handle, &status) } == 0 {
        Err(())
    } else {
        Ok(())
    }
}

static EXPLICIT_CONFIG: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

fn serve(handle: SERVICE_STATUS_HANDLE) -> Result<(), ()> {
    status(handle, SERVICE_START_PENDING, 0)?;
    let path = crate::resolve_windows_config_path(
        EXPLICIT_CONFIG.get().map(std::path::PathBuf::as_path),
        std::env::current_exe().ok().as_deref(),
        std::env::var("ProgramData").ok().as_deref(),
    )
    .ok_or(())?;
    let config = Config::load(&path)?;
    let url = config.endpoint()?;
    config.trust()?;
    let management = SocketAddr::new(config.management_ip, url.port_or_known_default().ok_or(())?);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| ())?;
    status(handle, SERVICE_RUNNING, 0)?;
    runtime.block_on(run(config, Session::new(management), false))
}

unsafe extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    let name = wide(NAME);
    let handle = unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control), null()) };
    if handle.is_null() {
        return;
    }
    let result = serve(handle);
    let _ = status(
        handle,
        SERVICE_STOPPED,
        if result.is_ok() { 0 } else { 1066 },
    );
}

pub fn dispatch(config_path: Option<std::path::PathBuf>) -> Result<(), ()> {
    if let Some(path) = config_path {
        let _ = EXPLICIT_CONFIG.set(path);
    }
    let mut name = wide(NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        Err(())
    } else {
        Ok(())
    }
}

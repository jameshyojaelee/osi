//! Desktop & CLI supervisor for OpenScienceInfra.
//!
//! Coordinates broker policy enforcement, child worker transports, file magic-byte sniffing,
//! SQLite durable jobs and single-use approvals, local IPC authentication, and verified bundle installs.

pub mod broker;
pub mod hub;
pub mod installer;
pub mod ipc;
pub mod jobs;
#[cfg(unix)]
pub mod sidecar;
pub mod sniff;
pub mod store;
pub mod transport;
pub mod uv_runner;

pub use broker::{
    capability_requires_calibration, is_inferential_capability, is_verified_core_pack,
    pixelogy_privacy_arg, ActOutcome, ActRequest, Broker, FindMatch, LiveExecutor, LoadedPack,
    PackCatalog, PreflightReport, PreflightStatus, RunRequest, ToolExecutor, WorkerExecutionResult,
};
pub use hub::{
    Caller, ConnectRequest, HUB_WINDOW, HubBackend, HubBrokerActRequest, HubBrokerApproveRequest,
    HubBrokerRunRequest, HubCompileRecipeRequest, HubConfig, HubPackDescriptor, RollbackReceipt,
};
pub use installer::{current_platform_key, default_osi_home, BundleInstaller, InstallReceipt};
#[cfg(unix)]
pub use ipc::{FramedIpcConnection, IpcConnection, IpcServer};
pub use ipc::{
    compute_hmac_hex, ensure_private_dir_0700, generate_hmac_key, is_pid_alive, read_key_file,
    read_length_framed, verify_hmac_hex, verify_private_dir_0700, write_key_file_0600,
    write_length_framed, MAX_IPC_FRAME_BYTES,
};
pub use jobs::{
    is_terminal_status, kill_process_group, InputHandle, JobItemRecord, JobRecord, JobStore,
    PlanRecord,
};
#[cfg(unix)]
pub use sidecar::{SidecarManager, SidecarMethod, SidecarSpec, SidecarStatus};
pub use sniff::{sniff_path, SniffOptions, SniffReport, SniffedFile};
pub use store::{
    AppResponse, DynamicStore, HostPlatform, InstalledApp, InstalledApps, Navigation,
    OsiAppProtocolHandler, PackageFiles, PackagePaths, PermissionPreview, StorePackage, StudioCapability,
    WindowIsolationPolicy, content_security_policy, host_init_script,
};
pub use transport::{
    http_mcp_call, map_exit_code, run_native_cli, spawn_js_worker, spawn_uv_python_worker,
    spawn_uv_python_worker_with_args, ChildSpawnSpec, ExitOutcome, HttpMcpServer, NativeCliOutput,
    StdioRpcClient,
};
pub use uv_runner::{
    AutoUiDescriptor, AutoUiField, AutoUiForm, AutoUiResult, InputWidget, ResultViewer, UvCommand,
    UvLock, UvPlan, UvRunner, UvRunnerSpec, build_auto_ui_descriptor,
};

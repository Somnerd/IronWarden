#![allow(clippy::double_must_use)]
#![recursion_limit = "2048"]

pub mod audit;
pub mod bridge;
pub mod grounding;
pub mod librarian;
pub mod metrics;
pub mod mitm;
pub mod ocr;
pub mod proxy;
pub mod router;
pub mod session;
pub mod sqlite_pool;
pub mod sse_proxy;
pub mod storage;

pub use audit::{AsyncAuditor, DynamicRemoteForwarder, HttpAuditForwarder, RemoteAuditForwarder};
pub use bridge::{
    create_bridge_router, create_bridge_router_with_management, BridgeState, ManagedPolicyPayload,
    ManagedRuntimeState, ManagementContext, PresetSwitchFn,
};
pub use grounding::{GroundingQueue, LocalSessionManager, SESSION_IDLE_TIMEOUT};
pub use librarian::LocalLibrarian;
pub use metrics::{GatewayMetrics, RedactionEvent};
pub use ocr::{ocr_capabilities, OcrCapabilities, OcrWorker, TesseractOcr};
pub use router::OpenAIGateway;
pub use storage::WorkerStorage;

#[doc(hidden)]
pub static TEST_ENV_MUTEX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

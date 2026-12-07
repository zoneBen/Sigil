//! Wire formats shared by the Sigil core, issuer and agent.
//!
//! This crate intentionally contains no cryptography and no I/O. It only
//! defines the byte layouts, JSON schemas and UTC window helpers.

pub mod error;
pub mod license;
pub mod payload;
pub mod profile;
pub mod protocol;
pub mod state;
pub mod time;

pub use error::{CoreError, CoreResult, ErrorCode};
pub use license::{
    LicenseFile, LICENSE_MAGIC, LICENSE_VERSION, MAX_LICENSE_SIZE, MAX_PAYLOAD_SIZE,
};
pub use payload::{
    LicensePayload, Limits, MachineBinding, MachineComponent, MachineMode, Quota, QuotaRules,
};
pub use profile::{MachineProfile, ProfileComponent};
pub use protocol::{
    CoreRequest, CoreResponse, ErrorDetail, LicenseView, ModuleRemaining, Remaining,
    WindowRemaining,
};
pub use state::Usage as UsageView;
pub use state::{Anchor, ModuleUsage, State, StateWindows, Usage, STATE_FMT};

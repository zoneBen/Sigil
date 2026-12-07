use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use sigil_format::{CoreRequest, CoreResponse};
use zeroize::Zeroize;

use crate::error::AgentError;
use crate::hardware;
use crate::host::{verify_core, WasmHost};
use crate::store::{self, Paths};

pub struct RunOptions<'a> {
    pub op: &'a str,
    pub license: &'a Path,
    pub core: &'a Path,
    pub state: Option<&'a Path>,
    pub anchor: Option<&'a Path>,
    pub secret: Option<&'a Path>,
    pub now: Option<i64>,
    pub module: Option<&'a str>,
    pub amount: Option<u32>,
    pub require_pinned_core: bool,
}

#[derive(Debug)]
pub struct RunOutcome {
    pub response: CoreResponse,
    pub paths: Paths,
}

impl RunOutcome {
    pub fn exit_code(&self) -> i32 {
        if self.response.ok {
            0
        } else {
            2
        }
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn read_file(path: &Path) -> Result<Vec<u8>, AgentError> {
    std::fs::read(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            AgentError::Usage(format!("file not found: {}", path.display()))
        } else {
            AgentError::Io(format!("failed to read {}: {error}", path.display()))
        }
    })
}

pub fn run(options: &RunOptions<'_>) -> Result<RunOutcome, AgentError> {
    let license_bytes = read_file(options.license)?;
    let license_id =
        store::license_id_from_bytes(&license_bytes).unwrap_or_else(|| "unknown".to_owned());
    let paths = Paths::resolve(
        options.license,
        options.state,
        options.anchor,
        options.secret,
        &license_id,
    );

    let core_bytes = read_file(options.core)?;
    let mut warnings = verify_core(&core_bytes, options.require_pinned_core)?;
    let mut host = WasmHost::new(&core_bytes)?;

    let profile = hardware::collect_profile();
    let now = options.now.unwrap_or_else(now_unix);
    if now < 0 {
        return Err(AgentError::Usage("now must be non-negative".into()));
    }

    let lock = store::lock_exclusive(&paths.lock)?;
    store::recover_backup(&paths.state)?;
    store::recover_backup(&paths.anchor)?;
    let mut device_secret = store::ensure_device_secret(&paths.secret)?;
    let state_hex = store::read_optional_hex(&paths.state)?;
    let anchor_hex = store::read_optional_hex(&paths.anchor)?;
    let had_state = state_hex.is_some();

    let mut request = CoreRequest {
        op: options.op.to_owned(),
        license_hex: hex::encode(&license_bytes),
        profile,
        now,
        state_hex,
        anchor_hex,
        device_secret_hex: Some(hex::encode(device_secret)),
        module: options.module.map(str::to_owned),
        amount: options.amount,
    };
    let mut request_bytes = serde_json::to_vec(&request)
        .map_err(|e| AgentError::Usage(format!("failed to serialize request: {e}")))?;
    device_secret.zeroize();
    if let Some(secret_hex) = request.device_secret_hex.as_mut() {
        secret_hex.zeroize();
    }
    drop(request);
    let response_bytes = host.invoke_json(&request_bytes)?;
    request_bytes.zeroize();
    let mut response: CoreResponse = serde_json::from_slice(&response_bytes)
        .map_err(|e| AgentError::Integrity(format!("core returned invalid response json: {e}")))?;
    response.warnings.append(&mut warnings);

    if response.ok {
        // On first activation write the anchor first: if that fails, no state
        // is persisted and no reset is consumed. For existing state write the
        // state first, so a failed anchor write cannot leave an anchor whose
        // tick is ahead of the state.
        persist(&paths, &response, !had_state)?;
    }

    store::unlock(&lock);
    Ok(RunOutcome { response, paths })
}

fn persist(paths: &Paths, response: &CoreResponse, anchor_first: bool) -> Result<(), AgentError> {
    let state = response.state_hex.as_deref();
    let anchor = response.anchor_hex.as_deref();
    if anchor_first {
        if let Some(anchor) = anchor {
            store::write_hex_atomic(&paths.anchor, anchor)?;
        }
        if let Some(state) = state {
            store::write_hex_atomic(&paths.state, state)?;
        }
    } else {
        if let Some(state) = state {
            store::write_hex_atomic(&paths.state, state)?;
        }
        if let Some(anchor) = anchor {
            store::write_hex_atomic(&paths.anchor, anchor)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_code_matches_response() {
        let outcome = RunOutcome {
            response: CoreResponse::success(),
            paths: Paths::resolve(Path::new("x.sigil"), None, None, None, "LIC"),
        };
        assert_eq!(outcome.exit_code(), 0);

        let denied = RunOutcome {
            response: CoreResponse {
                ok: false,
                ..CoreResponse::success()
            },
            paths: Paths::resolve(Path::new("x.sigil"), None, None, None, "LIC"),
        };
        assert_eq!(denied.exit_code(), 2);
    }
}

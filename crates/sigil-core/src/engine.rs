use serde_json::json;
use sigil_crypto::{decode_file, encode_file, verify_message, CryptoError, FileKind};
use sigil_format::{
    Anchor, CoreError, CoreRequest, CoreResponse, CoreResult, ErrorCode, LicenseFile,
    LicensePayload, LicenseView, MachineProfile, State, STATE_FMT,
};

use crate::machine::{self, MachineCheck};
use crate::quota;
use crate::trusted;

pub const MAX_REQUEST_SIZE: usize = 2 * 1024 * 1024;

pub fn handle_request_bytes(input: &[u8]) -> Vec<u8> {
    let response = if input.len() > MAX_REQUEST_SIZE {
        CoreResponse::from_error(&CoreError::new(
            ErrorCode::InvalidRequest,
            "request too large",
        ))
    } else {
        match serde_json::from_slice::<CoreRequest>(input) {
            Ok(request) => process(request),
            Err(error) => CoreResponse::from_error(&CoreError::new(
                ErrorCode::InvalidRequest,
                format!("invalid request json: {error}"),
            )),
        }
    };
    serde_json::to_vec(&response).unwrap_or_else(|_| {
        br#"{"ok":false,"code":13,"message":"failed to serialize response"}"#.to_vec()
    })
}

pub fn process(request: CoreRequest) -> CoreResponse {
    match process_inner(request) {
        Ok(response) => response,
        Err(error) => CoreResponse::from_error(&error),
    }
}

fn process_inner(request: CoreRequest) -> CoreResult<CoreResponse> {
    if request.now < 0 {
        return Err(CoreError::new(
            ErrorCode::InvalidRequest,
            "now must be non-negative",
        ));
    }

    let license_bytes = hex::decode(request.license_hex.trim())
        .map_err(|e| CoreError::new(ErrorCode::InvalidFormat, format!("license_hex: {e}")))?;
    let file = LicenseFile::parse(&license_bytes)?;
    let public = trusted::find_by_key_id(&file.key_id).ok_or_else(|| {
        CoreError::new(
            ErrorCode::UntrustedKey,
            format!("no trusted key for key_id {}", hex::encode(file.key_id)),
        )
    })?;
    let valid = match verify_message(&public, &file.payload, &file.signature) {
        Ok(valid) => valid,
        Err(CryptoError::InvalidKey) => {
            return Err(CoreError::new(
                ErrorCode::CoreInternal,
                "trusted issuer key is malformed",
            ))
        }
        Err(_) => false,
    };
    if !valid {
        return Err(CoreError::code(ErrorCode::BadSignature));
    }

    let payload: LicensePayload = serde_json::from_slice(&file.payload)?;
    payload.validate()?;

    if request.now < payload.not_before {
        return Err(CoreError::new(
            ErrorCode::NotYetValid,
            format!(
                "license is valid from {}, now is {}",
                payload.not_before, request.now
            ),
        ));
    }
    if let Some(expires_at) = payload.expires_at {
        if request.now > expires_at {
            return Err(CoreError::new(
                ErrorCode::Expired,
                format!("license expired at {expires_at}, now is {}", request.now),
            ));
        }
    }

    let check = machine::evaluate(&payload, &request.profile)?;
    let view = license_view(&payload, check.score_bp);

    match request.op.as_str() {
        "verify" => {
            let mut response = CoreResponse::success();
            response.license = Some(view);
            response.warnings = check.warnings;
            Ok(response)
        }
        "status" => run_state(request, payload, check, view, false),
        "quota" => run_state(request, payload, check, view, true),
        other => Err(CoreError::new(
            ErrorCode::UnsupportedOp,
            format!("unsupported op: {other}"),
        )),
    }
}

fn license_view(payload: &LicensePayload, score_bp: u32) -> LicenseView {
    LicenseView {
        license_id: payload.license_id.clone(),
        product: payload.product.clone(),
        modules: payload.modules.clone(),
        not_before: payload.not_before,
        expires_at: payload.expires_at,
        machine_mode: payload.machine_mode(),
        machine_score_bp: score_bp,
        quota_rules: payload.quotas.clone(),
    }
}

fn map_state_error(error: CryptoError) -> CoreError {
    match error {
        CryptoError::BindingMismatch => CoreError::code(ErrorCode::StateBindingMismatch),
        other => CoreError::new(ErrorCode::StateInvalid, format!("state file: {other}")),
    }
}

fn decode_state(
    hex_value: &str,
    payload: &LicensePayload,
    profile: &MachineProfile,
    device_secret: &[u8],
) -> CoreResult<State> {
    let bytes = hex::decode(hex_value.trim())
        .map_err(|e| CoreError::new(ErrorCode::StateInvalid, format!("state_hex: {e}")))?;
    let state: State = decode_file(
        FileKind::State,
        &bytes,
        &payload.license_id,
        &profile.machine_id,
        device_secret,
    )
    .map_err(map_state_error)?;
    if state.fmt != STATE_FMT {
        return Err(CoreError::new(
            ErrorCode::StateInvalid,
            format!("unsupported state fmt {}", state.fmt),
        ));
    }
    if !state.is_bound_to(&payload.license_id, &profile.machine_id) {
        return Err(CoreError::code(ErrorCode::StateBindingMismatch));
    }
    Ok(state)
}

fn decode_anchor(
    hex_value: &str,
    payload: &LicensePayload,
    profile: &MachineProfile,
    device_secret: &[u8],
) -> CoreResult<Anchor> {
    let bytes = hex::decode(hex_value.trim())
        .map_err(|e| CoreError::new(ErrorCode::StateInvalid, format!("anchor_hex: {e}")))?;
    let anchor: Anchor = decode_file(
        FileKind::Anchor,
        &bytes,
        &payload.license_id,
        &profile.machine_id,
        device_secret,
    )
    .map_err(map_state_error)?;
    if anchor.fmt != STATE_FMT {
        return Err(CoreError::new(
            ErrorCode::StateInvalid,
            format!("unsupported anchor fmt {}", anchor.fmt),
        ));
    }
    if !anchor.is_bound_to(&payload.license_id, &profile.machine_id) {
        return Err(CoreError::code(ErrorCode::StateBindingMismatch));
    }
    Ok(anchor)
}

fn run_state(
    request: CoreRequest,
    payload: LicensePayload,
    check: MachineCheck,
    view: LicenseView,
    consume: bool,
) -> CoreResult<CoreResponse> {
    let secret_hex = request.device_secret_hex.as_deref().ok_or_else(|| {
        CoreError::new(
            ErrorCode::InvalidRequest,
            "status/quota require device_secret_hex",
        )
    })?;
    let device_secret = hex::decode(secret_hex.trim()).map_err(|e| {
        CoreError::new(ErrorCode::InvalidRequest, format!("device_secret_hex: {e}"))
    })?;
    if device_secret.len() != 32 {
        return Err(CoreError::new(
            ErrorCode::InvalidRequest,
            "device_secret_hex must decode to 32 bytes",
        ));
    }

    let state = match request.state_hex.as_deref() {
        Some(value) if !value.trim().is_empty() => Some(decode_state(
            value,
            &payload,
            &request.profile,
            &device_secret,
        )?),
        _ => None,
    };
    let anchor = match request.anchor_hex.as_deref() {
        Some(value) if !value.trim().is_empty() => Some(decode_anchor(
            value,
            &payload,
            &request.profile,
            &device_secret,
        )?),
        _ => None,
    };

    let created = state.is_none();
    let anchor_reset = anchor.as_ref().map(|a| a.reset_count);

    // reset_count counts resets, not initializations. The first activation is
    // 0. A missing state file when an anchor exists (or a missing anchor when
    // a state exists) is treated as one reset, so deleting only one of the
    // two files cannot silently roll counters back.
    let effective_reset = match (&state, anchor_reset) {
        (Some(state), Some(anchor_reset)) => state.reset_count.max(anchor_reset),
        (Some(state), None) => state.reset_count.saturating_add(1),
        (None, Some(anchor_reset)) => anchor_reset.saturating_add(1),
        (None, None) => 0,
    };

    let mut state = match state {
        Some(state) => state,
        None => {
            let mut fresh = State::new(
                payload.license_id.clone(),
                request.profile.machine_id.clone(),
                request.now,
                effective_reset,
            );
            if let Some(anchor) = &anchor {
                fresh.global_tick = anchor.global_tick.saturating_add(1);
                fresh.last_seen = anchor.last_seen.max(request.now);
            }
            fresh
        }
    };

    state.reset_count = effective_reset;
    let max_resets = payload.limits().max_resets();
    if effective_reset > max_resets {
        return Err(CoreError::new(
            ErrorCode::ResetLimitExceeded,
            format!("reset_count {effective_reset} exceeds max_resets {max_resets}"),
        )
        .with_detail(json!({
            "reset_count": effective_reset,
            "max_resets": max_resets,
        })));
    }

    let skew = payload.limits().max_clock_skew_secs();
    if request.now.saturating_add(skew) < state.last_seen {
        return Err(rollback_error(
            "state_last_seen",
            state.last_seen,
            request.now,
        ));
    }
    if let Some(anchor) = &anchor {
        if request.now.saturating_add(skew) < anchor.last_seen {
            return Err(rollback_error(
                "anchor_last_seen",
                anchor.last_seen,
                request.now,
            ));
        }
        if state.global_tick < anchor.global_tick {
            return Err(rollback_error(
                "global_tick",
                anchor.global_tick as i64,
                state.global_tick as i64,
            ));
        }
    }

    state.clear_windows(request.now);

    let module = request.module.as_deref();
    if let Some(module) = module {
        if module.is_empty() || module.len() > 128 {
            return Err(CoreError::new(
                ErrorCode::InvalidRequest,
                "module name must be 1..=128 chars",
            ));
        }
        if !payload.modules.iter().any(|licensed| licensed == module) {
            return Err(CoreError::new(
                ErrorCode::ModuleNotLicensed,
                format!("module {module} is not licensed"),
            )
            .with_detail(json!({ "module": module })));
        }
    }

    if consume {
        let amount = request
            .amount
            .ok_or_else(|| CoreError::new(ErrorCode::InvalidRequest, "quota requires amount"))?
            as u64;
        quota::check_limits(&payload, &state, module, amount)?;
        state.bump(module, amount);
    }

    state.last_seen = state.last_seen.max(request.now);
    state.updated_at = state.last_seen;
    state.global_tick = state.global_tick.saturating_add(1);

    let state_bytes = encode_file(
        FileKind::State,
        &state,
        &payload.license_id,
        &request.profile.machine_id,
        &device_secret,
    )
    .map_err(|e| CoreError::new(ErrorCode::CoreInternal, format!("encode state: {e}")))?;
    let anchor = Anchor::from_state(&state);
    let anchor_bytes = encode_file(
        FileKind::Anchor,
        &anchor,
        &payload.license_id,
        &request.profile.machine_id,
        &device_secret,
    )
    .map_err(|e| CoreError::new(ErrorCode::CoreInternal, format!("encode anchor: {e}")))?;

    let mut warnings = check.warnings;
    if created {
        warnings.push("state_initialized".to_owned());
    }

    let mut response = CoreResponse::success();
    response.license = Some(view);
    response.state_hex = Some(hex::encode(state_bytes));
    response.anchor_hex = Some(hex::encode(anchor_bytes));
    response.state_created = created;
    response.usage = Some(state.usage.clone());
    response.remaining = Some(quota::remaining(&payload, &state, module));
    response.warnings = warnings;
    Ok(response)
}

fn rollback_error(field: &str, stored: i64, observed: i64) -> CoreError {
    CoreError::new(
        ErrorCode::ClockRollback,
        format!("clock rollback detected ({field}: stored {stored}, observed {observed})"),
    )
    .with_detail(json!({
        "field": field,
        "stored": stored,
        "observed": observed,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sigil_crypto::{encode_file, key_id, public_from_secret, sign_message};
    use sigil_format::{Limits, MachineBinding, MachineMode, ProfileComponent, Quota, QuotaRules};
    use std::collections::BTreeMap;

    const DEV_SECRET: &str = "3945208f7b2144b13f36e38ac6d39f95889393692860b51a42fb81ef4df7c5b8";
    const MACHINE_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn secret() -> [u8; 32] {
        hex::decode(DEV_SECRET).unwrap().try_into().unwrap()
    }

    fn profile() -> MachineProfile {
        MachineProfile {
            machine_id: MACHINE_ID.into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            collected_at: Some(1_000),
            components: vec![ProfileComponent {
                kind: "machine_id".into(),
                value: MACHINE_ID.into(),
            }],
        }
    }

    fn payload() -> LicensePayload {
        LicensePayload {
            fmt: 1,
            license_id: "LIC-TEST".into(),
            product: "demo".into(),
            issued_at: 1_000,
            not_before: 1_000,
            expires_at: None,
            modules: vec!["core".into(), "ai".into()],
            quotas: Some(QuotaRules {
                global: Some(Quota {
                    total: Some(100),
                    daily: Some(5),
                    ..Default::default()
                }),
                modules: BTreeMap::from([(
                    "ai".to_owned(),
                    Quota {
                        daily: Some(2),
                        ..Default::default()
                    },
                )]),
            }),
            machine: None,
            limits: None,
            metadata: None,
        }
    }

    fn signed(payload: &LicensePayload, secret: &[u8]) -> String {
        let bytes = serde_json::to_vec(payload).unwrap();
        let sig = sign_message(secret, &bytes).unwrap();
        let public = public_from_secret(secret).unwrap();
        hex::encode(
            LicenseFile::new(bytes, sig, key_id(&public))
                .unwrap()
                .to_bytes(),
        )
    }

    fn device_secret() -> [u8; 32] {
        [9u8; 32]
    }

    fn request(op: &str, license_hex: String) -> CoreRequest {
        CoreRequest {
            op: op.into(),
            license_hex,
            profile: profile(),
            now: 1_000,
            state_hex: None,
            anchor_hex: None,
            device_secret_hex: Some(hex::encode(device_secret())),
            module: None,
            amount: None,
        }
    }

    fn ok(response: CoreResponse) -> CoreResponse {
        assert!(response.ok, "expected ok, got {response:?}");
        response
    }

    #[test]
    fn verifies_valid_license() {
        let license = signed(&payload(), &secret());
        let response = ok(process(request("verify", license)));
        let view = response.license.unwrap();
        assert_eq!(view.license_id, "LIC-TEST");
        assert_eq!(view.modules, vec!["core", "ai"]);
    }

    #[test]
    fn rejects_bad_signature() {
        let payload = payload();
        let bytes = serde_json::to_vec(&payload).unwrap();
        let public = public_from_secret(&secret()).unwrap();
        let mut file = LicenseFile::new(bytes, [0u8; 64], key_id(&public)).unwrap();
        file.signature[0] = 1;
        let request = request("verify", hex::encode(file.to_bytes()));
        assert_eq!(process(request).code, ErrorCode::BadSignature.code());
    }

    #[test]
    fn rejects_expired() {
        let mut payload = payload();
        payload.expires_at = Some(1_500);
        let mut request = request("verify", signed(&payload, &secret()));
        request.now = 2_000;
        assert_eq!(process(request).code, ErrorCode::Expired.code());
    }

    #[test]
    fn status_requires_device_secret() {
        let license = signed(&payload(), &secret());
        let mut request = request("status", license);
        request.device_secret_hex = None;
        assert_eq!(process(request).code, ErrorCode::InvalidRequest.code());
    }

    #[test]
    fn rejects_module_not_licensed() {
        let license = signed(&payload(), &secret());
        let mut request = request("quota", license);
        request.module = Some("other".into());
        request.amount = Some(1);
        assert_eq!(process(request).code, ErrorCode::ModuleNotLicensed.code());
    }

    #[test]
    fn rejects_quota_overrun() {
        let license = signed(&payload(), &secret());
        let mut request = request("quota", license);
        request.module = Some("ai".into());
        request.amount = Some(3);
        assert_eq!(process(request).code, ErrorCode::QuotaExceeded.code());
    }

    #[test]
    fn quota_state_roundtrip_and_rollback() {
        let mut base = payload();
        base.issued_at = 0;
        base.not_before = 0;
        let license = signed(&base, &secret());

        let mut first = request("quota", license.clone());
        first.module = Some("ai".into());
        first.amount = Some(2);
        let first = ok(process(first));
        assert!(first.state_created);
        let state_hex = first.state_hex.unwrap();
        let anchor_hex = first.anchor_hex.unwrap();
        assert_eq!(first.remaining.as_ref().unwrap().modules["ai"].day, Some(0));

        // Reusing the returned state must fail: the daily module quota is 2.
        let mut second = request("quota", license.clone());
        second.module = Some("ai".into());
        second.amount = Some(1);
        second.state_hex = Some(state_hex.clone());
        second.anchor_hex = Some(anchor_hex.clone());
        assert_eq!(process(second).code, ErrorCode::QuotaExceeded.code());

        // Rolling the clock back beyond the skew is rejected.
        let mut rollback = request("status", license);
        rollback.now = 100; // first write was at 1000, skew is 300
        rollback.state_hex = Some(state_hex);
        rollback.anchor_hex = Some(anchor_hex);
        assert_eq!(process(rollback).code, ErrorCode::ClockRollback.code());
    }

    #[test]
    fn rejects_tampered_state() {
        let license = signed(&payload(), &secret());
        let first = request("status", license.clone());
        let first = ok(process(first));
        let mut state = hex::decode(first.state_hex.unwrap()).unwrap();
        let last = state.len() - 1;
        state[last] ^= 1;

        let mut second = request("status", license);
        second.state_hex = Some(hex::encode(state));
        second.anchor_hex = first.anchor_hex;
        assert_eq!(process(second).code, ErrorCode::StateInvalid.code());
    }

    #[test]
    fn zero_max_resets_allows_first_activation_only() {
        let mut payload = payload();
        payload.limits = Some(Limits {
            max_resets: Some(0),
            max_clock_skew_secs: None,
        });
        let license = signed(&payload, &secret());

        let first = ok(process(request("status", license.clone())));
        assert!(first.state_created);
        let state_hex = first.state_hex.unwrap();

        // Keeping the state but losing the anchor counts as one reset.
        let mut second = request("status", license);
        second.state_hex = Some(state_hex);
        assert_eq!(process(second).code, ErrorCode::ResetLimitExceeded.code());
    }

    #[test]
    fn reset_limit_is_enforced() {
        let license = signed(&payload(), &secret());
        let anchor = Anchor {
            fmt: STATE_FMT,
            license_id: "LIC-TEST".into(),
            machine_id: MACHINE_ID.into(),
            reset_count: 4,
            global_tick: 10,
            last_seen: 1_000,
        };
        let anchor_bytes = encode_file(
            FileKind::Anchor,
            &anchor,
            "LIC-TEST",
            MACHINE_ID,
            &device_secret(),
        )
        .unwrap();

        let mut request = request("status", license);
        request.anchor_hex = Some(hex::encode(anchor_bytes));
        assert_eq!(process(request).code, ErrorCode::ResetLimitExceeded.code());
    }

    #[test]
    fn strict_machine_mismatch_is_rejected() {
        let mut payload = payload();
        payload.machine = Some(MachineBinding {
            mode: MachineMode::Strict,
            machine_id: Some("b".repeat(64)),
            ..Default::default()
        });
        let license = signed(&payload, &secret());
        assert_eq!(
            process(request("verify", license)).code,
            ErrorCode::MachineMismatch.code()
        );
    }
}

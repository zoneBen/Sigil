use sm3::{Digest, Sm3};
use wasmi::{Engine, Linker, Memory, Module, Store, TypedFunc};

use crate::error::AgentError;

pub const ABI_VERSION: i32 = 1;
pub const MAX_REQUEST_SIZE: usize = 2 * 1024 * 1024;
pub const MAX_RESPONSE_SIZE: usize = 2 * 1024 * 1024;

fn sm3_hex(data: &[u8]) -> String {
    let mut hasher = Sm3::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut text = String::with_capacity(64);
    for byte in out {
        use std::fmt::Write;
        let _ = write!(&mut text, "{byte:02x}");
    }
    text
}

/// SM3 digest of a file, used by `sigil-agent core-hash`.
pub fn file_hash(path: &std::path::Path) -> Result<String, AgentError> {
    let bytes = std::fs::read(path)
        .map_err(|e| AgentError::Usage(format!("failed to read {}: {e}", path.display())))?;
    Ok(sm3_hex(&bytes))
}

/// Hash baked into the agent at build time by `SIGIL_CORE_SM3`.
pub fn pinned_core_hash() -> Option<&'static str> {
    option_env!("SIGIL_CORE_SM3")
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

/// Check the wasm file against the pinned SM3. Returns non-fatal warnings.
pub fn verify_core(bytes: &[u8], require_pinned: bool) -> Result<Vec<String>, AgentError> {
    let actual = sm3_hex(bytes);
    match pinned_core_hash() {
        Some(expected) if expected.eq_ignore_ascii_case(&actual) => Ok(Vec::new()),
        Some(expected) => Err(AgentError::Integrity(format!(
            "sigil_core.wasm hash mismatch: expected {expected}, got {actual}"
        ))),
        None if require_pinned => Err(AgentError::Integrity(
            "SIGIL_CORE_SM3 was not set at build time (--require-pinned-core)".into(),
        )),
        None => Ok(vec![
            "core_hash_unpinned: rebuild with SIGIL_CORE_SM3 for production".into(),
        ]),
    }
}

pub struct WasmHost {
    store: Store<()>,
    memory: Memory,
    alloc: TypedFunc<i32, i32>,
    invoke: TypedFunc<(i32, i32), i64>,
    free: TypedFunc<(i32, i32), ()>,
}

impl WasmHost {
    pub fn new(wasm: &[u8]) -> Result<Self, AgentError> {
        let engine = Engine::default();
        let module = Module::new(&engine, wasm)
            .map_err(|e| AgentError::Integrity(format!("failed to parse wasm: {e}")))?;
        if module.imports().count() != 0 {
            return Err(AgentError::Integrity(
                "sigil_core.wasm must not import host functions".into(),
            ));
        }

        let mut store = Store::new(&engine, ());
        let linker = Linker::<()>::new(&engine);
        let instance = linker
            .instantiate_and_start(&mut store, &module)
            .map_err(|e| AgentError::Integrity(format!("failed to instantiate wasm: {e}")))?;

        let version = instance
            .get_typed_func::<(), i32>(&store, "sigil_abi_version")
            .and_then(|f| f.call(&mut store, ()))
            .map_err(|e| AgentError::Integrity(format!("abi version call failed: {e}")))?;
        if version != ABI_VERSION {
            return Err(AgentError::Integrity(format!(
                "unsupported core ABI version {version}"
            )));
        }

        let alloc = instance
            .get_typed_func::<i32, i32>(&store, "sigil_alloc")
            .map_err(|e| AgentError::Integrity(format!("missing sigil_alloc: {e}")))?;
        let invoke = instance
            .get_typed_func::<(i32, i32), i64>(&store, "sigil_invoke")
            .map_err(|e| AgentError::Integrity(format!("missing sigil_invoke: {e}")))?;
        let free = instance
            .get_typed_func::<(i32, i32), ()>(&store, "sigil_free")
            .map_err(|e| AgentError::Integrity(format!("missing sigil_free: {e}")))?;
        let memory = instance
            .get_memory(&store, "memory")
            .ok_or_else(|| AgentError::Integrity("core has no exported memory".into()))?;

        Ok(Self {
            store,
            memory,
            alloc,
            invoke,
            free,
        })
    }

    pub fn invoke_json(&mut self, request: &[u8]) -> Result<Vec<u8>, AgentError> {
        if request.is_empty() || request.len() > MAX_REQUEST_SIZE {
            return Err(AgentError::Usage("request size out of range".into()));
        }
        let len = request.len() as i32;
        let ptr = self
            .alloc
            .call(&mut self.store, len)
            .map_err(|e| AgentError::Integrity(format!("sigil_alloc failed: {e}")))?;
        if ptr == 0 {
            return Err(AgentError::Integrity("sigil_alloc returned 0".into()));
        }
        if let Err(error) = self
            .memory
            .write(&mut self.store, ptr as u32 as usize, request)
        {
            let _ = self.free.call(&mut self.store, (ptr, len));
            return Err(AgentError::Integrity(format!(
                "failed to write request into wasm memory: {error}"
            )));
        }

        let packed = match self.invoke.call(&mut self.store, (ptr, len)) {
            Ok(value) => value as u64,
            Err(error) => {
                let _ = self.free.call(&mut self.store, (ptr, len));
                return Err(AgentError::Integrity(format!(
                    "sigil_invoke trapped: {error}"
                )));
            }
        };
        let out_ptr = (packed >> 32) as u32;
        let out_len = (packed & 0xffff_ffff) as u32;
        let memory_size = self.memory.data_size(&self.store);

        if out_ptr == 0 || out_len == 0 {
            let _ = self.free.call(&mut self.store, (ptr, len));
            return Err(AgentError::Integrity(
                "core returned an empty response buffer".into(),
            ));
        }
        if out_len as usize > MAX_RESPONSE_SIZE {
            let _ = self.free.call(&mut self.store, (ptr, len));
            return Err(AgentError::Integrity("core response is too large".into()));
        }
        let Some(out_end) = (out_ptr as usize).checked_add(out_len as usize) else {
            let _ = self.free.call(&mut self.store, (ptr, len));
            return Err(AgentError::Integrity(
                "core response pointer overflow".into(),
            ));
        };
        if out_end > memory_size {
            let _ = self.free.call(&mut self.store, (ptr, len));
            return Err(AgentError::Integrity(
                "core response points outside wasm memory".into(),
            ));
        }

        let mut out = vec![0u8; out_len as usize];
        let read = self.memory.read(&self.store, out_ptr as usize, &mut out);
        let _ = self.free.call(&mut self.store, (ptr, len));
        // Only free the output after its bounds have been validated.
        let _ = self
            .free
            .call(&mut self.store, (out_ptr as i32, out_len as i32));
        read.map(|_| out)
            .map_err(|e| AgentError::Integrity(format!("failed to read response: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_hash_is_absent_in_dev_builds() {
        // CI builds the wasm and runs the e2e test; the agent here is built
        // without SIGIL_CORE_SM3 unless the release pipeline sets it.
        let _ = pinned_core_hash();
    }

    #[test]
    fn rejects_garbage_wasm() {
        let error = WasmHost::new(b"not wasm").err().unwrap();
        assert_eq!(error.exit_code(), 4);
    }
}

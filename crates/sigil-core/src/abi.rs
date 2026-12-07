use crate::engine::{handle_request_bytes, MAX_REQUEST_SIZE};

pub const ABI_VERSION: i32 = 1;

#[no_mangle]
pub extern "C" fn sigil_abi_version() -> i32 {
    ABI_VERSION
}

/// Allocate a zero-filled buffer of `len` bytes inside wasm linear memory.
/// Returns 0 for invalid sizes or allocation failure.
#[no_mangle]
pub extern "C" fn sigil_alloc(len: u32) -> u32 {
    if len == 0 || len as usize > MAX_REQUEST_SIZE {
        return 0;
    }
    let boxed = vec![0u8; len as usize].into_boxed_slice();
    Box::into_raw(boxed) as *mut u8 as u32
}

/// Free a buffer returned by `sigil_alloc` or `sigil_invoke`.
///
/// # Safety
/// `ptr` must have been returned by this module and `len` must be the exact
/// length used at allocation time. Calling twice is undefined behavior.
#[no_mangle]
pub unsafe extern "C" fn sigil_free(ptr: u32, len: u32) {
    if ptr == 0 || len == 0 {
        return;
    }
    let slice = std::ptr::slice_from_raw_parts_mut(ptr as *mut u8, len as usize);
    // SAFETY: the caller contract requires a pointer+length pair produced by
    // `sigil_alloc`/`sigil_invoke`, which use the global allocator for a
    // `Box<[u8]>` of exactly this length.
    drop(unsafe { Box::from_raw(slice) });
}

/// Handle one JSON request. Returns `(out_ptr << 32) | out_len`.
///
/// # Safety
/// `ptr`/`len` must describe a readable region inside this module's own
/// linear memory.
#[no_mangle]
pub unsafe extern "C" fn sigil_invoke(ptr: u32, len: u32) -> u64 {
    if len as usize > MAX_REQUEST_SIZE {
        return 0;
    }
    // SAFETY: the host contract guarantees the region is readable for `len`
    // bytes; invalid pointers trap inside the runtime rather than corrupting
    // host memory.
    let input = unsafe { std::slice::from_raw_parts(ptr as *const u8, len as usize) };
    let response = handle_request_bytes(input).into_boxed_slice();
    let out_len = response.len() as u32;
    let out_ptr = Box::into_raw(response) as *mut u8 as u32;
    ((out_ptr as u64) << 32) | (out_len as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_version_is_one() {
        assert_eq!(sigil_abi_version(), 1);
    }

    #[test]
    fn alloc_and_free_roundtrip() {
        let len = 32u32;
        let ptr = sigil_alloc(len);
        assert_ne!(ptr, 0);
        // SAFETY: pointer came from sigil_alloc with the same length.
        unsafe { sigil_free(ptr, len) };
    }

    #[test]
    fn invoke_returns_parseable_error_for_garbage() {
        let input = b"not json";
        let ptr = sigil_alloc(input.len() as u32);
        assert_ne!(ptr, 0);
        // SAFETY: pointer came from sigil_alloc with enough capacity.
        unsafe { std::ptr::copy_nonoverlapping(input.as_ptr(), ptr as *mut u8, input.len()) };
        // SAFETY: ptr/len describe the buffer written above.
        let packed = unsafe { sigil_invoke(ptr, input.len() as u32) };
        let out_ptr = (packed >> 32) as u32;
        let out_len = packed as u32;
        assert_ne!(out_ptr, 0);
        // SAFETY: the returned pointer/length describe a wasm-owned buffer.
        let out =
            unsafe { std::slice::from_raw_parts(out_ptr as *const u8, out_len as usize).to_vec() };
        let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["ok"], false);
        // SAFETY: free both buffers with their exact lengths.
        unsafe {
            sigil_free(ptr, input.len() as u32);
            sigil_free(out_ptr, out_len);
        }
    }
}

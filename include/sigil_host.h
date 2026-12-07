/*
 * Sigil core WebAssembly ABI (version 1)
 *
 * This header describes the functions exported by sigil_core.wasm. It is not
 * a native library: load the wasm module with your runtime (wasmi, wazero,
 * wasm3, ...), then call these exports through function pointers.
 *
 * All pointers are offsets into the module's linear memory, not host pointers.
 */

#ifndef SIGIL_HOST_H
#define SIGIL_HOST_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SIGIL_ABI_VERSION 1
#define SIGIL_MAX_REQUEST_SIZE (2 * 1024 * 1024)
#define SIGIL_MAX_RESPONSE_SIZE (2 * 1024 * 1024)

/* () -> i32; must equal SIGIL_ABI_VERSION. */
typedef int32_t (*sigil_abi_version_fn)(void);

/* (i32 len) -> i32 ptr; 0 on failure. Buffer is zero-filled. */
typedef int32_t (*sigil_alloc_fn)(int32_t len);

/* (i32 ptr, i32 len); len must be the exact allocation length. */
typedef void (*sigil_free_fn)(int32_t ptr, int32_t len);

/*
 * (i32 ptr, i32 len) -> i64 packed
 *   out_ptr = (uint64_t)packed >> 32
 *   out_len = (uint32_t)packed
 *
 * The request and response are UTF-8 JSON. See docs/wasm-abi.md.
 * A return value of 0 means the module could not allocate a response.
 */
typedef int64_t (*sigil_invoke_fn)(int32_t ptr, int32_t len);

/*
 * Error codes returned in the response JSON:
 *   0 OK, 1 INVALID_FORMAT, 2 BAD_SIGNATURE, 3 UNTRUSTED_KEY,
 *   4 EXPIRED, 5 NOT_YET_VALID, 6 MACHINE_MISMATCH,
 *   7 MODULE_NOT_LICENSED, 8 QUOTA_EXCEEDED, 9 CLOCK_ROLLBACK,
 *   10 STATE_INVALID, 11 STATE_BINDING_MISMATCH, 12 RESET_LIMIT_EXCEEDED,
 *   13 CORE_INTERNAL, 14 UNSUPPORTED_OP, 15 INVALID_REQUEST,
 *   16 UNSUPPORTED_VERSION
 */

#ifdef __cplusplus
}
#endif

#endif /* SIGIL_HOST_H */

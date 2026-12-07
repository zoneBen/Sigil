package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/emmansun/gmsm/sm3"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

const (
	abiVersion      = 1
	maxRequestSize  = 2 * 1024 * 1024
	maxResponseSize = 2 * 1024 * 1024
)

type wasmHost struct {
	runtime wazero.Runtime
	module  api.Module
	memory  api.Memory
	alloc   api.Function
	invoke  api.Function
	free    api.Function
}

// newWasmHost loads sigil_core.wasm. expectedSM3, when non-empty, is checked
// before instantiation. Production hosts should always pin this value.
func newWasmHost(ctx context.Context, wasmBytes []byte, expectedSM3 string) (*wasmHost, error) {
	if expectedSM3 != "" {
		sum := sm3.Sum(wasmBytes)
		got := hex.EncodeToString(sum[:])
		if !strings.EqualFold(got, expectedSM3) {
			return nil, fmt.Errorf("sigil_core.wasm SM3 mismatch: expected %s, got %s", expectedSM3, got)
		}
	}

	rt := wazero.NewRuntime(ctx)
	compiled, err := rt.CompileModule(ctx, wasmBytes)
	if err != nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("compile wasm: %w", err)
	}
	if len(compiled.ImportedFunctions()) != 0 {
		_ = compiled.Close(ctx)
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("core must not import host functions")
	}
	mod, err := rt.InstantiateModule(ctx, compiled, wazero.NewModuleConfig())
	if err != nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("instantiate wasm: %w", err)
	}
	host := &wasmHost{runtime: rt, module: mod, memory: mod.Memory()}
	if host.memory == nil {
		host.Close(ctx)
		return nil, fmt.Errorf("core has no exported memory")
	}

	versionFn := mod.ExportedFunction("sigil_abi_version")
	if versionFn == nil {
		host.Close(ctx)
		return nil, fmt.Errorf("missing sigil_abi_version")
	}
	version, err := versionFn.Call(ctx)
	if err != nil {
		host.Close(ctx)
		return nil, fmt.Errorf("sigil_abi_version: %w", err)
	}
	if len(version) != 1 || version[0] != abiVersion {
		host.Close(ctx)
		return nil, fmt.Errorf("unsupported core ABI version: %v", version)
	}

	host.alloc = mod.ExportedFunction("sigil_alloc")
	host.invoke = mod.ExportedFunction("sigil_invoke")
	host.free = mod.ExportedFunction("sigil_free")
	if host.alloc == nil || host.invoke == nil || host.free == nil {
		host.Close(ctx)
		return nil, fmt.Errorf("core is missing sigil_alloc/invoke/free")
	}
	return host, nil
}

func (h *wasmHost) Close(ctx context.Context) {
	if h.runtime != nil {
		_ = h.runtime.Close(ctx)
	}
}

// Invoke performs one ABI call and returns the response bytes.
func (h *wasmHost) Invoke(ctx context.Context, request []byte) ([]byte, error) {
	if len(request) == 0 || len(request) > maxRequestSize {
		return nil, fmt.Errorf("request size out of range")
	}

	allocated, err := h.alloc.Call(ctx, uint64(len(request)))
	if err != nil {
		return nil, fmt.Errorf("sigil_alloc: %w", err)
	}
	if len(allocated) != 1 {
		return nil, fmt.Errorf("sigil_alloc returned %d values", len(allocated))
	}
	reqPtr := uint32(allocated[0])
	if reqPtr == 0 {
		return nil, fmt.Errorf("sigil_alloc returned 0")
	}
	if !h.memory.Write(reqPtr, request) {
		_, _ = h.free.Call(ctx, uint64(reqPtr), uint64(len(request)))
		return nil, fmt.Errorf("request does not fit in wasm memory")
	}

	packedValues, err := h.invoke.Call(ctx, uint64(reqPtr), uint64(len(request)))
	_, _ = h.free.Call(ctx, uint64(reqPtr), uint64(len(request)))
	if err != nil {
		return nil, fmt.Errorf("sigil_invoke: %w", err)
	}
	if len(packedValues) != 1 {
		return nil, fmt.Errorf("sigil_invoke returned %d values", len(packedValues))
	}

	packed := packedValues[0]
	outPtr := uint32(packed >> 32)
	outLen := uint32(packed)
	if outPtr == 0 || outLen == 0 {
		return nil, fmt.Errorf("core returned an empty response buffer")
	}
	if outLen > maxResponseSize {
		return nil, fmt.Errorf("core response is too large")
	}
	if uint64(outPtr)+uint64(outLen) > uint64(h.memory.Size()) {
		return nil, fmt.Errorf("core response points outside wasm memory")
	}

	out, ok := h.memory.Read(outPtr, outLen)
	if !ok {
		return nil, fmt.Errorf("failed to read core response")
	}
	// Copy before freeing; memory contents are not stable after free.
	response := append([]byte(nil), out...)
	_, _ = h.free.Call(ctx, uint64(outPtr), uint64(outLen))
	return response, nil
}

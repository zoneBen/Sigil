// Command sigil-example-go-host is a minimal Go host for sigil_core.wasm.
//
// It uses wazero (pure Go) to call the Sigil ABI directly, and demonstrates:
// - loading and optionally pinning the core wasm by SM3
// - the request/response JSON protocol
// - state/anchor persistence with an exclusive lock
// - per-device secret creation
//
// Run `go run . --help` for usage.
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"
)

const (
	exitAllowed = 0
	exitDenied  = 2
	exitUsage   = 3
	exitCore    = 4
	exitIO      = 5
)

type appError struct {
	code int
	err  error
}

func fail(code int, format string, args ...any) *appError {
	return &appError{code: code, err: fmt.Errorf(format, args...)}
}

func main() {
	code, err := run()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err.err)
	}
	os.Exit(code)
}

func run() (int, *appError) {
	corePath := flag.String("core", "sigil_core.wasm", "path to sigil_core.wasm")
	licensePath := flag.String("license", "", "path to the .sigil license")
	profilePath := flag.String("profile", "", "machine profile JSON from `sigil-agent machine-info`")
	statePath := flag.String("state", "", "state file (default: next to the license)")
	anchorPath := flag.String("anchor", "", "anchor file (default: next to the license)")
	secretPath := flag.String("secret", "", "device secret file (default: next to the license)")
	op := flag.String("op", "status", "verify | status | quota")
	moduleName := flag.String("module", "", "module name (quota only)")
	amount := flag.Uint("amount", 1, "quota amount (quota only)")
	coreSM3 := flag.String("core-sm3", "", "expected SM3 of sigil_core.wasm (recommended)")
	flag.Parse()

	if *licensePath == "" || *profilePath == "" {
		return exitUsage, fail(exitUsage, "--license and --profile are required")
	}
	switch *op {
	case "verify", "status", "quota":
	default:
		return exitUsage, fail(exitUsage, "unsupported --op %q (use verify, status or quota)", *op)
	}
	if *amount == 0 || *amount > 1_000_000 {
		return exitUsage, fail(exitUsage, "--amount must be in 1..=1000000")
	}
	if *coreSM3 == "" {
		fmt.Fprintln(os.Stderr, "warning: --core-sm3 is not set; production hosts must pin the core hash")
	}

	licenseBytes, err := os.ReadFile(*licensePath)
	if err != nil {
		return exitUsage, fail(exitUsage, "read license: %v", err)
	}
	profile, err := readProfile(*profilePath)
	if err != nil {
		return exitUsage, fail(exitUsage, "%v", err)
	}
	coreBytes, err := os.ReadFile(*corePath)
	if err != nil {
		return exitUsage, fail(exitUsage, "read core: %v", err)
	}

	ctx := context.Background()
	host, hostErr := newWasmHost(ctx, coreBytes, *coreSM3)
	if hostErr != nil {
		return exitCore, fail(exitCore, "%v", hostErr)
	}
	defer host.Close(ctx)

	paths := resolvePaths(*licensePath, *statePath, *anchorPath, *secretPath)
	lock, err := lockState(paths)
	if err != nil {
		return exitIO, fail(exitIO, "%v", err)
	}
	defer func() { _ = lock.Unlock() }()

	stateHex, err := readHexFile(paths.state)
	if err != nil {
		return exitIO, fail(exitIO, "%v", err)
	}
	anchorHex, err := readHexFile(paths.anchor)
	if err != nil {
		return exitIO, fail(exitIO, "%v", err)
	}
	secret, err := ensureSecret(paths.secret)
	if err != nil {
		return exitIO, fail(exitIO, "%v", err)
	}

	var module *string
	if *moduleName != "" {
		value := *moduleName
		module = &value
	}
	request := coreRequest{
		Op:              *op,
		LicenseHex:      hex.EncodeToString(licenseBytes),
		Profile:         profile,
		Now:             time.Now().Unix(),
		StateHex:        stateHex,
		AnchorHex:       anchorHex,
		DeviceSecretHex: hex.EncodeToString(secret),
		Module:          module,
	}
	if *op == "quota" {
		value := uint32(*amount)
		request.Amount = &value
	}

	requestBytes, err := json.Marshal(request)
	if err != nil {
		return exitUsage, fail(exitUsage, "encode request: %v", err)
	}
	responseBytes, err := host.Invoke(ctx, requestBytes)
	if err != nil {
		return exitCore, fail(exitCore, "%v", err)
	}

	var pretty bytes.Buffer
	if err := json.Indent(&pretty, responseBytes, "", "  "); err != nil {
		return exitCore, fail(exitCore, "core returned invalid JSON: %v", err)
	}
	fmt.Println(pretty.String())

	var response coreResponse
	if err := json.Unmarshal(responseBytes, &response); err != nil {
		return exitCore, fail(exitCore, "decode response: %v", err)
	}
	for _, warning := range response.Warnings {
		fmt.Fprintln(os.Stderr, "warning:", warning)
	}
	if !response.OK {
		return exitDenied, nil
	}

	if response.StateHex != nil {
		if err := writeHexAtomic(paths.state, *response.StateHex); err != nil {
			return exitIO, fail(exitIO, "%v", err)
		}
	}
	if response.AnchorHex != nil {
		if err := writeHexAtomic(paths.anchor, *response.AnchorHex); err != nil {
			return exitIO, fail(exitIO, "%v", err)
		}
	}
	return exitAllowed, nil
}

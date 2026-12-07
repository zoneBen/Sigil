package main

import "encoding/json"

// coreRequest matches the JSON schema documented in docs/wasm-abi.md.
type coreRequest struct {
	Op              string          `json:"op"`
	LicenseHex      string          `json:"license_hex"`
	Profile         json.RawMessage `json:"profile"`
	Now             int64           `json:"now"`
	StateHex        *string         `json:"state_hex"`
	AnchorHex       *string         `json:"anchor_hex"`
	DeviceSecretHex string          `json:"device_secret_hex"`
	Module          *string         `json:"module"`
	Amount          *uint32         `json:"amount"`
}

// coreResponse keeps the nested payloads as raw JSON so this example does not
// need to mirror every response type.
type coreResponse struct {
	OK           bool            `json:"ok"`
	Code         int             `json:"code"`
	Message      string          `json:"message"`
	License      json.RawMessage `json:"license,omitempty"`
	StateHex     *string         `json:"state_hex,omitempty"`
	AnchorHex    *string         `json:"anchor_hex,omitempty"`
	StateCreated bool            `json:"state_created"`
	Usage        json.RawMessage `json:"usage,omitempty"`
	Remaining    json.RawMessage `json:"remaining,omitempty"`
	Warnings     []string        `json:"warnings,omitempty"`
	Detail       json.RawMessage `json:"detail,omitempty"`
}

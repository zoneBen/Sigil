package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/gofrs/flock"
)

type statePaths struct {
	state  string
	anchor string
	secret string
	lock   string
}

func resolvePaths(licensePath, statePath, anchorPath, secretPath string) statePaths {
	dir := filepath.Dir(licensePath)
	if statePath == "" {
		statePath = filepath.Join(dir, "sigil.state")
	}
	if anchorPath == "" {
		anchorPath = filepath.Join(dir, "sigil.anchor")
	}
	if secretPath == "" {
		secretPath = filepath.Join(dir, "device.secret")
	}
	return statePaths{
		state:  statePath,
		anchor: anchorPath,
		secret: secretPath,
		lock:   statePath + ".lock",
	}
}

func lockState(paths statePaths) (*flock.Flock, error) {
	if err := os.MkdirAll(filepath.Dir(paths.lock), 0o755); err != nil {
		return nil, fmt.Errorf("create lock directory: %w", err)
	}
	fileLock := flock.New(paths.lock)
	if err := fileLock.Lock(); err != nil {
		return nil, fmt.Errorf("lock %s: %w", paths.lock, err)
	}
	return fileLock, nil
}

// readHexFile returns the file contents as hex, or nil when the file is absent.
func readHexFile(path string) (*string, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	value := hex.EncodeToString(data)
	return &value, nil
}

func writeHexAtomic(path, value string) error {
	data, err := hex.DecodeString(value)
	if err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp state: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("fsync temp state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp state: %w", err)
	}

	if err := os.Rename(tmpName, path); err != nil {
		// Windows may refuse to replace an existing file.
		if removeErr := os.Remove(path); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return fmt.Errorf("replace %s: %w", path, removeErr)
		}
		if err := os.Rename(tmpName, path); err != nil {
			return fmt.Errorf("rename state into place: %w", err)
		}
	}
	return nil
}

// ensureSecret loads the per-device secret or creates a new 32-byte one.
// The file holds 64 lowercase hex characters and is created 0600 on Unix.
func ensureSecret(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		return decodeSecret(data, path)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read device secret: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create secret directory: %w", err)
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, fmt.Errorf("generate device secret: %w", err)
	}

	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil, fmt.Errorf("read concurrently created secret: %w", readErr)
		}
		return decodeSecret(data, path)
	}
	if err != nil {
		return nil, fmt.Errorf("create device secret: %w", err)
	}
	defer file.Close()

	if _, err := file.WriteString(hex.EncodeToString(secret) + "\n"); err != nil {
		return nil, fmt.Errorf("write device secret: %w", err)
	}
	if err := file.Sync(); err != nil {
		return nil, fmt.Errorf("fsync device secret: %w", err)
	}
	return secret, nil
}

func decodeSecret(data []byte, path string) ([]byte, error) {
	decoded, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(decoded) != 32 {
		return nil, fmt.Errorf("%s must contain 64 hex characters (32 bytes)", path)
	}
	return decoded, nil
}

func readProfile(path string) (json.RawMessage, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read profile: %w", err)
	}
	if !json.Valid(data) {
		return nil, fmt.Errorf("%s is not valid JSON", path)
	}
	return json.RawMessage(data), nil
}

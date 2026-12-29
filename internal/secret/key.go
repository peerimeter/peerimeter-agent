// Package secret handles protected local secrets, including WireGuard keys.
// Callers must not log secrets or serialize them into general diagnostics.
package secret

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
)

// ErrIncompleteKeyCleanup marks a failed cleanup after an incomplete key write.
var ErrIncompleteKeyCleanup = errors.New("incomplete private key could not be removed")

// Generate returns a freshly generated, clamped X25519 WireGuard private key.
func Generate() ([32]byte, error) {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return [32]byte{}, errors.New("generate private key: random source failed")
	}
	key[0] &= 248
	key[31] &= 127
	key[31] |= 64
	return key, nil
}

// Public derives the WireGuard public key without exposing private material.
func Public(key [32]byte) ([32]byte, error) {
	if key == [32]byte{} {
		return [32]byte{}, errors.New("private key must not be zero")
	}
	private, err := ecdh.X25519().NewPrivateKey(key[:])
	if err != nil {
		return [32]byte{}, errors.New("derive public key: invalid private key")
	}
	var public [32]byte
	copy(public[:], private.PublicKey().Bytes())
	return public, nil
}

// Load checks the opened file's security and reads a base64-encoded 32-byte
// private key. Error messages deliberately omit paths and file contents.
func Load(path string) (key [32]byte, result error) {
	f, err := openProtected(path)
	if err != nil {
		return [32]byte{}, withKeyResource(err, path, "open")
	}
	defer func() {
		if err := f.Close(); err != nil {
			result = errors.Join(result, keyFileFailure("close private key: operation failed", path, "close", err))
		}
	}()
	data, err := io.ReadAll(io.LimitReader(f, 129))
	if err != nil {
		return [32]byte{}, keyFileFailure("read private key: operation failed", path, "read", err)
	}
	if len(data) > 128 {
		return [32]byte{}, keyFileFailure("read private key: file is oversized", path, "read", nil)
	}
	encoded := strings.TrimSpace(string(data))
	if len(encoded) != 44 {
		return [32]byte{}, keyFileFailure("private key: expected a base64-encoded 32-byte key", path, "decode", nil)
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(decoded) != 32 {
		return [32]byte{}, keyFileFailure("private key: expected a base64-encoded 32-byte key", path, "decode", err)
	}
	copy(key[:], decoded)
	if key == [32]byte{} {
		return [32]byte{}, keyFileFailure("private key must not be zero", path, "decode", nil)
	}
	return key, nil
}

// WriteNew creates a key file with private permissions at creation time. It
// refuses to replace an existing file. The containing directory must be trusted.
func WriteNew(path string, key [32]byte) (result error) {
	if key == [32]byte{} {
		return errors.New("private key must not be zero")
	}
	f, err := createProtected(path)
	if err != nil {
		return withKeyResource(err, path, "create")
	}
	closed := false
	defer func() {
		if !closed {
			if err := f.Close(); err != nil {
				result = errors.Join(result, keyFileFailure("close private key: operation failed", path, "close", err))
			}
		}
		if result != nil {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				cleanupErr := keyFileFailure("remove incomplete private key: operation failed", path, "remove", err)
				result = errors.Join(result, fmt.Errorf("%w: %w", ErrIncompleteKeyCleanup, cleanupErr))
			}
		}
	}()
	if _, err := io.WriteString(f, base64.StdEncoding.EncodeToString(key[:])+"\n"); err != nil {
		return keyFileFailure("write private key: operation failed", path, "write", err)
	}
	if err := f.Sync(); err != nil {
		return keyFileFailure("write private key: sync failed", path, "sync", err)
	}
	if err := f.Close(); err != nil {
		closed = true
		return keyFileFailure("write private key: close failed", path, "close", err)
	}
	closed = true
	return nil
}

func withKeyResource(err error, path, operation string) error {
	if resource, detail, ok := diagnostic.Resource(err); ok {
		if strings.HasPrefix(detail, "operation=") {
			return err
		}
		return diagnostic.WithResource(err, resource, "operation="+operation+"; cause="+detail)
	}
	return keyFileFailure(err.Error(), path, operation, nil)
}

func keyFileFailure(message, path, operation string, cause error) error {
	detail := "operation=" + operation
	if cause != nil {
		detail += "; cause=" + cause.Error()
	}
	return diagnostic.WithResource(errors.New(message), path, detail)
}

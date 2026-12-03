package secret

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
)

// CreateProtectedFile exclusively creates an empty file with restrictive
// owner and ACL checks completed before the caller can write data.
func CreateProtectedFile(path string) (*os.File, error) {
	f, err := createProtected(path)
	if err != nil {
		return nil, errors.New("could not create protected file")
	}
	if err := VerifyProtectedFile(f); err != nil {
		f.Close()
		_ = os.Remove(path)
		return nil, errors.New("new file did not pass protected-file checks")
	}
	return f, nil
}

// VerifyProtectedFile checks the open file descriptor for a private regular
// file without links. It can be called before writing sensitive contents.
func VerifyProtectedFile(f *os.File) error {
	if f == nil {
		return errors.New("protected file handle is unavailable")
	}
	return verifyProtectedFile(f)
}

// ReadProtectedText reads a small credential file after applying the same
// owner, permission, link and ACL checks used for private-key files.
func ReadProtectedText(path string, maxBytes int64) (string, error) {
	if maxBytes < 1 {
		return "", errors.New("protected secret: invalid size limit")
	}
	f, err := openProtected(path)
	if err != nil {
		return "", errors.New("protected secret file is unavailable or has unsafe permissions")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return "", errors.New("protected secret file is unreadable or too large")
	}
	return string(data), nil
}

// ReplaceProtectedText atomically writes protected text, replacing an existing
// file only after the new file has passed the protected-file checks.
func ReplaceProtectedText(path, value string) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return diagnostic.WithResource(errors.New("cannot create protected secret directory"), directory, err.Error())
	}
	for range 8 {
		var suffix [16]byte
		if _, err := rand.Read(suffix[:]); err != nil {
			return errors.New("cannot generate protected secret temporary name")
		}
		temporary := filepath.Join(directory, ".peerimeter-secret-"+hex.EncodeToString(suffix[:])+".tmp")
		file, err := CreateProtectedFile(temporary)
		if err != nil {
			if _, statErr := os.Lstat(temporary); os.IsNotExist(statErr) {
				return diagnostic.WithResource(errors.New("cannot create protected secret temporary file"), temporary, "operation=create; reason="+err.Error())
			}
			continue
		}
		if _, err := fmt.Fprintln(file, value); err != nil {
			file.Close()
			_ = os.Remove(temporary)
			return diagnostic.WithResource(errors.New("cannot write protected secret temporary file"), temporary, err.Error())
		}
		if err := file.Sync(); err != nil {
			file.Close()
			_ = os.Remove(temporary)
			return diagnostic.WithResource(errors.New("cannot sync protected secret temporary file"), temporary, err.Error())
		}
		if err := file.Close(); err != nil {
			_ = os.Remove(temporary)
			return diagnostic.WithResource(errors.New("cannot close protected secret temporary file"), temporary, err.Error())
		}
		if err := replaceProtectedFile(temporary, path); err != nil {
			_ = os.Remove(temporary)
			return diagnostic.WithResource(errors.New("cannot atomically replace protected secret file"), path, err.Error())
		}
		return nil
	}
	return errors.New("cannot allocate protected secret temporary file")
}

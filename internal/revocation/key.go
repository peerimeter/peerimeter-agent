// Package revocation manages node-specific keys used to authorize self-unregistration.
package revocation

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/secret"
)

const messageDomain = "peerimeter-self-unregister-v1"

func LoadOrCreatePrivateKey(path string) (ed25519.PrivateKey, error) {
	if _, err := os.Lstat(path); err == nil {
		return LoadPrivateKey(path)
	} else if !os.IsNotExist(err) {
		return nil, errors.New("cannot inspect self-unregistration key")
	}
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, errors.New("generate self-unregistration key: random source failed")
	}
	if err := secret.WriteNew(path, seed); err != nil {
		return nil, errors.New("cannot save protected self-unregistration key")
	}
	return ed25519.NewKeyFromSeed(seed[:]), nil
}

func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	seed, err := secret.Load(path)
	if err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(seed[:]), nil
}

func RotatePrivateKey(path string) error {
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return errors.New("generate replacement self-unregistration key: random source failed")
	}
	for range 8 {
		var suffix [16]byte
		if _, err := rand.Read(suffix[:]); err != nil {
			return errors.New("generate temporary self-unregistration key path: random source failed")
		}
		temporary := filepath.Join(filepath.Dir(path), ".peerimeter-revoke-"+hex.EncodeToString(suffix[:])+".tmp")
		if err := secret.WriteNew(temporary, seed); err != nil {
			if _, statErr := os.Lstat(temporary); os.IsNotExist(statErr) {
				return errors.New("cannot stage replacement self-unregistration key")
			}
			continue
		}
		if err := replacePrivateKey(temporary, path); err != nil {
			_ = os.Remove(temporary)
			return errors.New("cannot atomically replace self-unregistration key")
		}
		return nil
	}
	return errors.New("cannot create temporary self-unregistration key")
}

func PublicKey(privateKey ed25519.PrivateKey) (string, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return "", errors.New("self-unregistration private key is invalid")
	}
	return base64.StdEncoding.EncodeToString(privateKey.Public().(ed25519.PublicKey)), nil
}

func Message(networkID, nodeID string) ([]byte, error) {
	if !config.ValidIdentifier(networkID) || !config.ValidIdentifier(nodeID) {
		return nil, errors.New("network ID or node ID is invalid")
	}
	return []byte(messageDomain + "\n" + networkID + "\n" + nodeID), nil
}

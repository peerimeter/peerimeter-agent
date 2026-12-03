// Package revocation manages node-specific keys used to authorize self-unregistration.
package revocation

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"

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

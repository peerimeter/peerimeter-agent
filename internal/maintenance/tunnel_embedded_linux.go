//go:build linux

package maintenance

import (
	"context"
	"errors"
)

func RunEmbeddedTunnel(context.Context, Config) error {
	return errors.New("the persistent maintenance helper is only used on macOS and Windows")
}

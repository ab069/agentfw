//go:build !linux

package sandbox

import (
	"errors"

	"github.com/ab069/agentfw/internal/policy"
)

func ApplyLandlock(_ *policy.Config) error {
	return errors.New("Landlock sandboxing is only supported on Linux 5.13+")
}

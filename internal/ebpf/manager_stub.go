//go:build !linux || noebpf

package ebpf

import (
	"context"
	"errors"

	"github.com/ab069/agentfw/internal/policy"
)

var ErrUnsupportedOS = errors.New("this binary was built without the Linux eBPF backend")

type Manager struct{}

func NewManager(_ *policy.Config, _ uint16, _ uint64) (*Manager, error) {
	return nil, ErrUnsupportedOS
}

func (m *Manager) SetTaint(_ uint64, _ bool) error { return ErrUnsupportedOS }
func (m *Manager) StreamEvents(_ context.Context, _ func(Event)) error {
	return ErrUnsupportedOS
}
func (m *Manager) Close() error { return nil }

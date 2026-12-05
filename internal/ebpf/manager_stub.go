//go:build !linux

package ebpf

import (
	"context"
	"errors"

	"github.com/ab069/agentfw/internal/policy"
)

var ErrUnsupportedOS = errors.New("eBPF LSM kernel enforcement requires Linux (5.7+ with CONFIG_BPF_LSM=y)")

type Manager struct{}

func NewManager(_ *policy.Config, _ uint16) (*Manager, error) {
	return nil, ErrUnsupportedOS
}

func (m *Manager) RegisterSession(_ uint32, _ uint64) error { return ErrUnsupportedOS }
func (m *Manager) SetTaint(_ uint64, _ bool) error          { return ErrUnsupportedOS }
func (m *Manager) StreamEvents(_ context.Context, _ func(Event)) error {
	return ErrUnsupportedOS
}
func (m *Manager) Close() error { return nil }

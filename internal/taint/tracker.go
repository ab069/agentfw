package taint

import (
	"sync"
	"sync/atomic"
)

// OnTaintFunc is invoked when a session transitions from CLEAN to TAINTED.
type OnTaintFunc func(sessionID uint64, reason string)

// Tracker maintains per-session taint state in userspace and notifies kernel maps.
type Tracker struct {
	mu      sync.RWMutex
	tainted map[uint64]string
	onTaint OnTaintFunc
	nextID  atomic.Uint64
}

func NewTracker(onTaint OnTaintFunc) *Tracker {
	t := &Tracker{
		tainted: make(map[uint64]string),
		onTaint: onTaint,
	}
	t.nextID.Store(1)
	return t
}

func (t *Tracker) NewSessionID() uint64 {
	return t.nextID.Add(1)
}

func (t *Tracker) MarkTainted(sessionID uint64, reason string) bool {
	t.mu.Lock()
	_, already := t.tainted[sessionID]
	if !already {
		t.tainted[sessionID] = reason
	}
	t.mu.Unlock()

	if !already && t.onTaint != nil {
		t.onTaint(sessionID, reason)
	}
	return !already
}

func (t *Tracker) IsTainted(sessionID uint64) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	_, ok := t.tainted[sessionID]
	return ok
}

func (t *Tracker) Reason(sessionID uint64) string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.tainted[sessionID]
}

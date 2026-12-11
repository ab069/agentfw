package ebpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"time"
)

const (
	TaintClean    uint8 = 0
	TaintExternal uint8 = 1

	HookFork          uint8 = 1
	HookExec          uint8 = 2
	HookFileOpen      uint8 = 3
	HookSocketConnect uint8 = 4

	ActionAllow uint8 = 0
	ActionAudit uint8 = 1
	ActionBlock uint8 = 2
)

// Event mirrors struct agentfw_event in bpf/agentfw.bpf.c.
type Event struct {
	TimestampNs uint64
	SessionID   uint64
	PID         uint32
	PPID        uint32
	TaintState  uint8
	Hook        uint8
	Action      uint8
	Pad         uint8
	Comm        [16]byte
	Detail      [64]byte
}

type NameKey struct {
	Name [32]byte
}

type PolicyConfig struct {
	Enforce                  uint8
	BlockPrivateIPs          uint8
	BlockDirectEgressOnTaint uint8
	Reserved                 uint8
	ProxyPort                uint16
	Pad                      uint16
	// agentfw's own PID inside its PID namespace; processes it forks join SessionID.
	LauncherTgid uint32
	Pad2         uint32
	SessionID    uint64
	PidnsDev     uint64
	PidnsIno     uint64
}

func MakeNameKey(s string) NameKey {
	var k NameKey
	copy(k.Name[:len(k.Name)-1], s)
	return k
}

func DecodeEvent(raw []byte) (Event, error) {
	var ev Event
	if len(raw) < binary.Size(ev) {
		return ev, fmt.Errorf("short event sample: got %d bytes, want %d", len(raw), binary.Size(ev))
	}
	err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &ev)
	return ev, err
}

func (e Event) CommString() string {
	return cString(e.Comm[:])
}

func (e Event) DetailString() string {
	return cString(e.Detail[:])
}

func (e Event) HookName() string {
	switch e.Hook {
	case HookFork:
		return "fork"
	case HookExec:
		return "exec"
	case HookFileOpen:
		return "file_open"
	case HookSocketConnect:
		return "socket_connect"
	default:
		return fmt.Sprintf("hook(%d)", e.Hook)
	}
}

func (e Event) ActionName() string {
	switch e.Action {
	case ActionAllow:
		return "ALLOW"
	case ActionAudit:
		return "AUDIT"
	case ActionBlock:
		return "BLOCK"
	default:
		return fmt.Sprintf("ACTION(%d)", e.Action)
	}
}

func (e Event) TaintName() string {
	if e.TaintState == TaintExternal {
		return "TAINTED"
	}
	return "CLEAN"
}

func (e Event) FormatLine() string {
	return fmt.Sprintf("[%s] %s hook=%s taint=%s pid=%d ppid=%d comm=%s detail=%q",
		time.Now().Format("15:04:05"),
		e.ActionName(),
		e.HookName(),
		e.TaintName(),
		e.PID,
		e.PPID,
		e.CommString(),
		e.DetailString(),
	)
}

func cString(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		return string(b[:idx])
	}
	return string(b)
}

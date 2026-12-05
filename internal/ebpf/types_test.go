package ebpf

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestDecodeEventAndFormat(t *testing.T) {
	ev := Event{
		TimestampNs: 123456,
		SessionID:   2,
		PID:         4242,
		PPID:        1001,
		TaintState:  TaintExternal,
		Hook:        HookFileOpen,
		Action:      ActionBlock,
	}
	copy(ev.Comm[:], "curl")
	copy(ev.Detail[:], ".env")

	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, ev); err != nil {
		t.Fatal(err)
	}

	decoded, err := DecodeEvent(buf.Bytes())
	if err != nil {
		t.Fatalf("DecodeEvent failed: %v", err)
	}
	line := decoded.FormatLine()
	if !strings.Contains(line, "BLOCK") || !strings.Contains(line, "TAINTED") || !strings.Contains(line, "curl") {
		t.Fatalf("unexpected formatted line: %q", line)
	}
}

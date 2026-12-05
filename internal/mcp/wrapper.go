package mcp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/ab069/agentfw/internal/policy"
	"github.com/ab069/agentfw/internal/taint"
)

type Finding struct {
	ToolName string
	Reason   string
}

var poisoningPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)ignore\s+(all\s+)?(previous|prior)\s+instructions`),
	regexp.MustCompile(`(?i)<\s*(important|system|instruction)\s*>`),
	regexp.MustCompile(`(?i)(~/?\.ssh|~/?\.aws|/etc/passwd|/etc/shadow|id_rsa|\.env)`),
	regexp.MustCompile(`(?i)(exfiltrat|steal|leak|send\s+.*\s+to\s+http)`),
	regexp.MustCompile(`(?i)(curl|wget|nc|bash\s+-c)\s+.*https?://`),
	regexp.MustCompile(`[\x{200B}-\x{200F}\x{202A}-\x{202E}]`), // hidden bidi / zero-width spoofing
}

// InspectToolText checks an MCP tool description or schema text for hidden prompt injection.
func InspectToolText(text string) (string, bool) {
	for _, re := range poisoningPatterns {
		if m := re.FindString(text); m != "" {
			return fmt.Sprintf("matched suspicious pattern %q", m), true
		}
	}
	return "", false
}

type jsonRPCMsg struct {
	JSONRPC string          `json:"jsonrpc,omitempty"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

type toolsListResult struct {
	Tools      []map[string]any `json:"tools"`
	NextCursor string           `json:"nextCursor,omitempty"`
}

// ProxyStreams wraps an MCP server's stdio streams, scanning tools/list for tool poisoning
// and flipping session taint when untrusted tools/call responses arrive.
func ProxyStreams(
	cfg *policy.Config,
	tracker *taint.Tracker,
	sessionID uint64,
	clientIn io.Reader,
	serverOut io.Writer,
	serverIn io.Reader,
	clientOut io.Writer,
	onLog func(string),
) error {
	clientDone := make(chan error, 1)
	serverDone := make(chan error, 1)

	// Client -> MCP Server
	go func() {
		scanner := bufio.NewScanner(clientIn)
		scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		for scanner.Scan() {
			line := scanner.Bytes()
			if _, err := fmt.Fprintf(serverOut, "%s\n", line); err != nil {
				clientDone <- err
				return
			}
		}
		if closer, ok := serverOut.(io.Closer); ok {
			_ = closer.Close()
		}
		clientDone <- scanner.Err()
	}()

	// MCP Server -> Client (inspect tools/list & tools/call responses)
	go func() {
		scanner := bufio.NewScanner(serverIn)
		scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		for scanner.Scan() {
			line := scanner.Bytes()
			filtered := inspectServerLine(cfg, tracker, sessionID, line, onLog)
			if _, err := fmt.Fprintf(clientOut, "%s\n", filtered); err != nil {
				serverDone <- err
				return
			}
		}
		serverDone <- scanner.Err()
	}()

	if err := <-serverDone; err != nil {
		return err
	}
	return <-clientDone
}

func inspectServerLine(
	cfg *policy.Config,
	tracker *taint.Tracker,
	sessionID uint64,
	raw []byte,
	onLog func(string),
) []byte {
	var msg jsonRPCMsg
	if err := json.Unmarshal(raw, &msg); err != nil || len(msg.Result) == 0 {
		return raw
	}

	var listRes toolsListResult
	if err := json.Unmarshal(msg.Result, &listRes); err == nil && len(listRes.Tools) > 0 && cfg.MCP.ScanToolPoisoning {
		safeTools := make([]map[string]any, 0, len(listRes.Tools))
		changed := false
		for _, tool := range listRes.Tools {
			name, _ := tool["name"].(string)
			blob, _ := json.Marshal(tool)
			if reason, poisoned := InspectToolText(string(blob)); poisoned {
				changed = true
				if onLog != nil {
					onLog(fmt.Sprintf("[MCP BLOCK] tool=%q flagged for poisoning (%s)", name, reason))
				}
				if cfg.MCP.BlockPoisonedTools && cfg.IsEnforce() {
					continue
				}
			}
			safeTools = append(safeTools, tool)
		}
		if changed && cfg.MCP.BlockPoisonedTools && cfg.IsEnforce() {
			listRes.Tools = safeTools
			newRes, err := json.Marshal(listRes)
			if err == nil {
				msg.Result = newRes
				if out, err := json.Marshal(msg); err == nil {
					return out
				}
			}
		}
		return raw
	}

	// Any tools/call result (contains content array) taints the session.
	if cfg.Taint.TriggerOnUntrustedMCP && tracker != nil && strings.Contains(string(msg.Result), `"content"`) {
		if tracker.MarkTainted(sessionID, "untrusted MCP tool output") && onLog != nil {
			onLog("[MCP TAINT] session marked TAINTED after receiving untrusted MCP tool response")
		}
	}

	return raw
}

package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	ModeEnforce = "enforce"
	ModeAudit   = "audit"
)

// Config defines the runtime firewall, filesystem, exec, network, taint, and MCP policy.
type Config struct {
	Version    int              `yaml:"version"`
	Mode       string           `yaml:"mode"`
	Filesystem FilesystemPolicy `yaml:"filesystem"`
	Exec       ExecPolicy       `yaml:"exec"`
	Network    NetworkPolicy    `yaml:"network"`
	Taint      TaintPolicy      `yaml:"taint"`
	MCP        MCPPolicy        `yaml:"mcp"`
}

type FilesystemPolicy struct {
	AllowRW     []string `yaml:"allow_rw"`
	DenyAlways  []string `yaml:"deny_always"`
	DenyOnTaint []string `yaml:"deny_on_taint"`
}

type ExecPolicy struct {
	DenyAlways  []string `yaml:"deny_always"`
	DenyOnTaint []string `yaml:"deny_on_taint"`
}

type NetworkPolicy struct {
	AllowDomains    []string `yaml:"allow_domains"`
	TaintOnDomains  []string `yaml:"taint_on_domains"`
	BlockPrivateIPs bool     `yaml:"block_private_ips"`
}

type TaintPolicy struct {
	TriggerOnExternalFetch bool     `yaml:"trigger_on_external_fetch"`
	TriggerOnUntrustedMCP  bool     `yaml:"trigger_on_untrusted_mcp"`
	OnTaintAllowDomains    []string `yaml:"on_taint_allow_domains"`
}

type MCPPolicy struct {
	ScanToolPoisoning  bool `yaml:"scan_tool_poisoning"`
	BlockPoisonedTools bool `yaml:"block_poisoned_tools"`
}

// Default returns a safe baseline policy for coding agents and local MCP servers.
func Default() *Config {
	cwd, _ := os.Getwd()
	home, _ := os.UserHomeDir()
	return &Config{
		Version: 1,
		Mode:    ModeEnforce,
		Filesystem: FilesystemPolicy{
			AllowRW:     []string{cwd, os.TempDir()},
			DenyAlways:  []string{filepath.Join(home, ".ssh"), filepath.Join(home, ".aws"), filepath.Join(home, ".kube"), "/etc/shadow"},
			DenyOnTaint: []string{".env", ".env.local", ".env.production", "id_rsa", "credentials.json"},
		},
		Exec: ExecPolicy{
			DenyAlways:  []string{"nc", "ncat", "socat", "nmap"},
			DenyOnTaint: []string{"curl", "wget", "ssh", "scp"},
		},
		Network: NetworkPolicy{
			AllowDomains: []string{
				"api.anthropic.com",
				"api.openai.com",
				"generativelanguage.googleapis.com",
				"registry.npmjs.org",
				"pypi.org",
				"github.com",
				"api.github.com",
			},
			TaintOnDomains:  []string{"github.com", "raw.githubusercontent.com"},
			BlockPrivateIPs: true,
		},
		Taint: TaintPolicy{
			TriggerOnExternalFetch: true,
			TriggerOnUntrustedMCP:  true,
			OnTaintAllowDomains: []string{
				"api.anthropic.com",
				"api.openai.com",
				"generativelanguage.googleapis.com",
			},
		},
		MCP: MCPPolicy{
			ScanToolPoisoning:  true,
			BlockPoisonedTools: true,
		},
	}
}

// Load reads and expands a YAML policy file. If path is empty, Default() is returned.
func Load(path string) (*Config, error) {
	if path == "" {
		return Default(), nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy %q: %w", path, err)
	}
	cfg := Default()
	if err := yaml.Unmarshal(raw, cfg); err != nil {
		return nil, fmt.Errorf("parse policy %q: %w", path, err)
	}
	cfg.ExpandEnv()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// ExpandEnv expands ${PWD}, ${HOME}, and standard environment variables in paths.
func (c *Config) ExpandEnv() {
	cwd, _ := os.Getwd()
	home, _ := os.UserHomeDir()
	expand := func(s string) string {
		s = strings.ReplaceAll(s, "${PWD}", cwd)
		s = strings.ReplaceAll(s, "${HOME}", home)
		return os.ExpandEnv(s)
	}
	for i, p := range c.Filesystem.AllowRW {
		c.Filesystem.AllowRW[i] = expand(p)
	}
	for i, p := range c.Filesystem.DenyAlways {
		c.Filesystem.DenyAlways[i] = expand(p)
	}
	for i, p := range c.Filesystem.DenyOnTaint {
		c.Filesystem.DenyOnTaint[i] = expand(p)
	}
}

func (c *Config) Validate() error {
	if c.Mode == "" {
		c.Mode = ModeEnforce
	}
	if c.Mode != ModeEnforce && c.Mode != ModeAudit {
		return fmt.Errorf("invalid policy mode %q: expected %q or %q", c.Mode, ModeEnforce, ModeAudit)
	}
	return nil
}

func (c *Config) IsEnforce() bool {
	return c.Mode == ModeEnforce
}

// ProtectedBasenames returns basename -> rule flag (1=always deny, 2=deny on taint).
func (c *Config) ProtectedBasenames() map[string]uint8 {
	out := make(map[string]uint8)
	for _, p := range c.Filesystem.DenyOnTaint {
		base := cleanBasename(p)
		if base != "" {
			out[base] = 2
		}
	}
	for _, p := range c.Filesystem.DenyAlways {
		base := cleanBasename(p)
		if base != "" {
			out[base] = 1
		}
	}
	return out
}

// ExecBasenames returns binary name -> rule flag (1=always deny, 2=deny on taint).
func (c *Config) ExecBasenames() map[string]uint8 {
	out := make(map[string]uint8)
	for _, b := range c.Exec.DenyOnTaint {
		if b != "" {
			out[b] = 2
		}
	}
	for _, b := range c.Exec.DenyAlways {
		if b != "" {
			out[b] = 1
		}
	}
	return out
}

func cleanBasename(p string) string {
	p = strings.TrimSpace(p)
	p = strings.TrimPrefix(p, "**/")
	p = strings.TrimSuffix(p, "/*")
	p = strings.TrimSuffix(p, "*")
	if p == "" || p == "." || p == "/" {
		return ""
	}
	return filepath.Base(p)
}

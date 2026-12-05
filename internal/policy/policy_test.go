package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadAndExpand(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "agentfw.yaml")
	raw := `version: 1
mode: audit
filesystem:
  allow_rw:
    - "${PWD}/work"
  deny_always:
    - "${HOME}/.aws"
  deny_on_taint:
    - "**/.env*"
exec:
  deny_always: ["nc"]
  deny_on_taint: ["curl"]
`
	if err := os.WriteFile(p, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.IsEnforce() {
		t.Fatalf("expected audit mode, got enforce")
	}

	files := cfg.ProtectedBasenames()
	if files[".aws"] != 1 {
		t.Fatalf("expected .aws rule=1, got %d", files[".aws"])
	}
	if files[".env"] != 2 {
		t.Fatalf("expected .env rule=2, got %d", files[".env"])
	}

	bins := cfg.ExecBasenames()
	if bins["nc"] != 1 || bins["curl"] != 2 {
		t.Fatalf("unexpected exec rules: %+v", bins)
	}
}

func TestInvalidMode(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(p, []byte("mode: invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Fatal("expected error for invalid mode")
	}
}

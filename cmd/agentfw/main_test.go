package main

import (
	"os"
	"path/filepath"
	"testing"
)

// Enforce mode must not start the agent when no kernel layer (eBPF or Landlock) is active.
func TestRunRefusesEnforceWithoutKernelEnforcement(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may load the eBPF LSM, so the refusal path is not reached")
	}
	p := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(p, []byte("version: 1\nmode: enforce\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The test binary with no tests to run exits 0, so 0 here would mean the agent ran.
	if code := runWrapped([]string{"--policy", p, "--", os.Args[0], "-test.run=^$"}); code != 1 {
		t.Fatalf("runWrapped exit = %d, want 1 (refuse to run)", code)
	}
}

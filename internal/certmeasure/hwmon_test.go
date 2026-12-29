package certmeasure

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAMDGPUMax(t *testing.T) {
	root := t.TempDir()
	write := func(device, file, value string) {
		t.Helper()
		dir := filepath.Join(root, device)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, file), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("hwmon0", "name", "k10temp")
	write("hwmon0", "temp1_input", "87000")
	write("hwmon1", "name", "amdgpu\n")
	write("hwmon1", "temp1_input", "unavailable")
	write("hwmon1", "temp2_crit", "99000")
	if amdgpuMax(root) != nil {
		t.Fatal("no valid GPU readings")
	}
	write("hwmon1", "temp2_input", "62500\n")
	write("hwmon2", "name", "amdgpu")
	write("hwmon2", "temp1_input", "61250")
	if c := amdgpuMax(root); c == nil || *c != 62.5 {
		t.Fatalf("unexpected maximum %v", c)
	}
}

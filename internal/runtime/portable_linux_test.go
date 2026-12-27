package runtime

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestPortablePrivateModel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "model.gguf")
	if err := os.WriteFile(path, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	args := portableAccess(llamaTestImage, path, BackendLlamaCppCPU)
	if len(args) != 1 || args[0] != fmt.Sprintf("--user=%d:%d", os.Getuid(), os.Getgid()) {
		t.Fatal(args)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if args := portableAccess(llamaTestImage, path, BackendLlamaCppCPU); len(args) != 0 {
		t.Fatal(args)
	}
}

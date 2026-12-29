package runtime

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestStageMetalAsset(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bench.test.sig" {
			fmt.Fprint(w, "signature")
			return
		}
		fmt.Fprint(w, "fixture")
	}))
	defer server.Close()
	for _, pin := range []string{"", strings.Repeat("a", 64), fmt.Sprintf("%x", sha256.Sum256([]byte("fixture")))} {
		path, observed, err := stageMetalAsset(context.Background(), server.Client(), server.URL+"/bench", t.TempDir(), pin)
		if pin == strings.Repeat("a", 64) {
			if err == nil {
				t.Fatal("accepted wrong Metal image")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if observed != fmt.Sprintf("%x", sha256.Sum256([]byte("fixture"))) {
			t.Fatal("missing measured digest")
		}
		if sig, err := os.ReadFile(path + ".test.sig"); err != nil || string(sig) != "signature" {
			t.Fatal("missing companion signature")
		}
	}
}

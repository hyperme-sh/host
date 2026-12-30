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

func TestSignedMetalDigest(t *testing.T) {
	digest := strings.Repeat("a", 64)
	for _, tc := range []struct {
		published, pin string
		ok             bool
	}{
		{digest, "", true}, {digest, digest, true}, {digest, strings.Repeat("b", 64), false}, {"", "", false}, {"", digest, true}, {"short", "", false},
	} {
		got, err := (llamaProof{metalBench: tc.published}).metalDigest(tc.pin)
		if (err == nil) != tc.ok || (tc.ok && got != digest) {
			t.Fatalf("published %q pin %q got %q, %v", tc.published, tc.pin, got, err)
		}
	}
}

//go:build linux && integration

package installer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/FyberLabs/hypermesh-host/internal/hostregistration"
	"github.com/FyberLabs/hypermesh-host/internal/tunnel"
)

// Run in the TEST qualification namespace with egress UDP 51820 blocked.
// The caller owns the allocated inactive TEST peer and supplies it via stdin.
func TestSharedTestWireGuardWebSocket(t *testing.T) {
	var fixture struct {
		Tunnel  hostregistration.OnboardingTunnel `json:"tunnel"`
		Private string                            `json:"private_key"`
	}
	input := json.NewDecoder(io.LimitReader(os.Stdin, 16*1024))
	if err := input.Decode(&fixture); err != nil {
		t.Fatal("invalid private fixture input")
	}
	public, err := tunnel.PublicFromPrivate(fixture.Private)
	if err != nil || fixture.Tunnel.Validate(public) != nil {
		t.Fatal("invalid or mismatched inactive peer allocation")
	}
	_, port, err := net.SplitHostPort(fixture.Tunnel.Endpoint)
	if err != nil || port != "51820" {
		t.Fatal("test requires assigned UDP endpoint on port 51820")
	}
	t.Setenv("HYPERMESH_WG_GATEWAY_URL", "https://chat.test.hyperme.sh")
	p := newWireguardProbe()
	dir, err := os.MkdirTemp("/run", "hypermesh-fallback-")
	if err != nil {
		t.Fatal("cannot prepare private fixture directory")
	}
	t.Cleanup(func() {
		if err := os.Remove(dir); err != nil {
			t.Error("private fixture staging was not cleaned")
		}
	})
	p.stagingDir = dir
	seed := sha256.Sum256([]byte(dir))
	digest := hex.EncodeToString(seed[:])
	iface := "hm" + digest[:12]
	run := p.run
	selected := ""
	verified := false
	p.run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		output, err := run(ctx, name, args...)
		if err != nil {
			return output, err
		}
		if name == "wg" && len(args) == 6 && args[0] == "set" && args[1] == iface && args[2] == "peer" && args[3] == fixture.Tunnel.ServerPublicKey && args[4] == "endpoint" {
			ip, _, e := net.SplitHostPort(args[5])
			if e == nil && ip == "127.0.0.1" {
				selected = args[5]
			} else {
				selected = ""
			}
		}
		if name == "ping" && selected != "" {
			raw, e := run(ctx, "wg", "show", iface, "endpoints")
			fields := strings.Fields(string(raw))
			if e != nil || len(fields) != 2 || fields[0] != fixture.Tunnel.ServerPublicKey || fields[1] != selected {
				return nil, fmt.Errorf("unexpected WireGuard transport during overlay echo")
			}
			verified = true
		}
		return output, nil
	}
	observed, err := p.check(t.Context(), fixture.Tunnel, fixture.Private, public, "kernel", digest)
	if err != nil {
		t.Fatal(err)
	}
	if observed.IsZero() || !verified || p.exists(iface) {
		t.Fatal("expected fresh handshake, overlay echo through WebSocket, and removal of temporary interface")
	}
	t.Log("Host WireGuard handshake and interface-bound ICMP reply verified through chat.test.hyperme.sh TCP 443; temporary peer removed")
}

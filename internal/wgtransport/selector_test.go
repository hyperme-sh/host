package wgtransport

import (
	"testing"
	"time"
)

func TestGatewayOrigin(t *testing.T) {
	for _, input := range []string{"http://gateway", "https://", "https://gateway:80", "https://user@gateway", "https://gateway/path", "https://gateway?q=secret", "https://gateway/#fragment"} {
		if _, err := gatewayURL(input); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
	got, err := gatewayURL("https://chat.test.hyperme.sh")
	if err != nil || got != "wss://chat.test.hyperme.sh/v1/tunnels/wireguard" {
		t.Fatalf("got %q, %v", got, err)
	}
}
func TestRecentHandshake(t *testing.T) {
	now := time.Unix(1000, 0)
	for _, test := range []struct {
		when  string
		fresh bool
	}{{"0", false}, {"820", false}, {"821", true}, {"1000", true}, {"1001", false}} {
		fresh, err := recentHandshake(test.when, now)
		if err != nil || fresh != test.fresh {
			t.Errorf("time %s: %v %v", test.when, fresh, err)
		}
	}
	if _, err := recentHandshake("bad", now); err == nil {
		t.Error("accepted a malformed handshake timestamp")
	}
}

package wgtransport

import (
	"context"
	"errors"
	"net"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Selector belongs to a single reconciler. Call Close on revoke and shutdown.
type Selector struct {
	origin, iface, peer, udp string
	since                    time.Time
	bridgeLost               time.Time
	b                        *bridge
	port                     int
}

func (s *Selector) Close() {
	if s.b != nil {
		s.b.close()
		<-s.b.done
	}
	*s = Selector{}
}

func (s *Selector) Endpoint(ctx context.Context, origin, iface, peer, udp string) (string, error) {
	if s.iface != iface || s.peer != peer || s.udp != udp || s.origin != origin {
		s.Close()
		s.origin, s.iface, s.peer, s.udp, s.since = origin, iface, peer, udp, time.Now()
	}
	if _, err := gatewayURL(origin); err != nil {
		return "", err
	}
	grace := 20 * time.Second
	if !s.bridgeLost.IsZero() {
		grace = 5 * time.Second
	}
	if time.Since(s.since) < grace {
		return udp, nil
	}
	portRaw, err := wgCommand(ctx, "show", iface, "listen-port").Output()
	if err != nil {
		s.Close()
		return udp, nil
	}
	port, err := strconv.Atoi(strings.TrimSpace(string(portRaw)))
	if err != nil || port < 1 || port > 65535 {
		return "", errors.New("invalid WireGuard listen port")
	}
	if s.b != nil {
		select {
		case <-s.b.done:
			s.b = nil
			s.bridgeLost = time.Now()
			s.since = s.bridgeLost
			return udp, nil
		default:
		}
		if s.port == port {
			return s.b.local.LocalAddr().String(), nil
		}
		s.b.close()
		<-s.b.done
		s.b = nil
		s.bridgeLost = time.Now()
		s.since = s.bridgeLost
		return udp, nil
	}
	rows, err := wgCommand(ctx, "show", iface, "latest-handshakes").Output()
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(rows), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[0] != peer {
			continue
		}
		fresh, err := recentHandshake(fields[1], time.Now(), s.bridgeLost)
		if err != nil {
			return "", err
		}
		if fresh {
			return udp, nil
		}
		s.b, err = connect(ctx, origin, port)
		if err != nil {
			return udp, err
		}
		s.port = port
		return s.b.local.LocalAddr().String(), nil
	}
	return udp, nil
}

func Origin(udp string) string {
	host, _, err := net.SplitHostPort(udp)
	if err != nil {
		return ""
	}
	return "https://" + net.JoinHostPort(host, "443")
}

// SetEndpoint updates an existing peer on a provisioned interface. The caller
// owns the interface configuration while the helper is running.
func SetEndpoint(ctx context.Context, iface, peer, endpoint string) error {
	return changeEndpoint(ctx, iface, peer, "", endpoint)
}

// Restore only touches the assigned peer if it still uses this bridge's socket.
func (s *Selector) Restore(ctx context.Context) error {
	if s.b == nil {
		return nil
	}
	return changeEndpoint(ctx, s.iface, s.peer, s.b.local.LocalAddr().String(), s.udp)
}

func changeEndpoint(ctx context.Context, iface, peer, expected, endpoint string) error {
	rows, err := wgCommand(ctx, "show", iface, "endpoints").Output()
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(rows), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || f[0] != peer {
			continue
		}
		if f[1] == endpoint || (expected != "" && f[1] != expected) {
			return nil
		}
		return wgCommand(ctx, "set", iface, "peer", peer, "endpoint", endpoint).Run()
	}
	return errors.New("assigned WireGuard peer is missing")
}

func recentHandshake(raw string, now, after time.Time) (bool, error) {
	last, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return false, err
	}
	age := now.Sub(time.Unix(last, 0))
	return last > 0 && last > after.Unix() && age >= 0 && age < 3*time.Minute, nil
}

func wgCommand(ctx context.Context, args ...string) *exec.Cmd {
	binary := "/usr/bin/wg"
	if runtime.GOOS == "darwin" {
		binary = "/usr/local/libexec/hypermesh/wg"
	}
	return exec.CommandContext(ctx, binary, args...)
}

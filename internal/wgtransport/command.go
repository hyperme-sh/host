package wgtransport

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"time"
)

func Run(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("wg-transport", flag.ContinueOnError)
	iface := flags.String("interface", "", "provisioned WireGuard interface")
	peer := flags.String("peer", "", "assigned WireGuard peer public key")
	udp := flags.String("udp-endpoint", "", "assigned Gateway UDP endpoint")
	origin := flags.String("gateway-url", "", "HTTPS Gateway origin for WebSocket fallback")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *iface == "" || *peer == "" || *origin == "" {
		return errors.New("interface, peer, and gateway-url are required")
	}
	if _, err := gatewayURL(*origin); err != nil {
		return err
	}
	if _, _, err := net.SplitHostPort(*udp); err != nil {
		return fmt.Errorf("udp-endpoint: %w", err)
	}
	var s Selector
	defer s.Close()
	defer func() {
		restore, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.Restore(restore); err != nil {
			log.Printf("restore WireGuard endpoint: %v", err)
		}
	}()
	timer := time.NewTicker(5 * time.Second)
	defer timer.Stop()
	last := ""
	for {
		endpoint, err := s.Endpoint(ctx, *origin, *iface, *peer, *udp)
		if err != nil {
			log.Printf("check Gateway fallback: %v", err)
		}
		if endpoint != "" && endpoint != last {
			if err := SetEndpoint(ctx, *iface, *peer, endpoint); err != nil {
				return err
			}
			last = endpoint
		}
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
		}
	}
}

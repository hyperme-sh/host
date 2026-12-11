// Package wgtransport carries an assigned peer's encrypted WireGuard datagrams.
package wgtransport

import (
	"context"
	"errors"
	"net"
	"net/url"
	"time"

	"github.com/gorilla/websocket"
)

const protocol = "wireguard.v1"
const maxPacket = 65507

func gatewayURL(origin string) (string, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || (u.Port() != "" && u.Port() != "443") {
		return "", errors.New("expected HTTPS Gateway origin on port 443")
	}
	u.Scheme = "wss"
	u.Path = "/v1/tunnels/wireguard"
	return u.String(), nil
}

type bridge struct {
	local  *net.UDPConn
	remote *websocket.Conn
	done   chan struct{}
}

func connect(ctx context.Context, origin string, port int) (*bridge, error) {
	target, err := gatewayURL(origin)
	if err != nil {
		return nil, err
	}
	if port < 1 || port > 65535 {
		return nil, errors.New("invalid WireGuard listen port")
	}
	d := websocket.Dialer{HandshakeTimeout: 5 * time.Second, Subprotocols: []string{protocol}}
	ws, resp, err := d.DialContext(ctx, target, nil)
	if err != nil {
		if resp != nil {
			resp.Body.Close()
		}
		return nil, err
	}
	if ws.Subprotocol() != protocol {
		ws.Close()
		return nil, errors.New("Gateway did not select WireGuard protocol")
	}
	local, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		ws.Close()
		return nil, err
	}
	b := &bridge{local: local, remote: ws, done: make(chan struct{})}
	ws.SetReadLimit(maxPacket)
	ws.SetReadDeadline(time.Now().Add(90 * time.Second))
	ws.SetPongHandler(func(string) error { return ws.SetReadDeadline(time.Now().Add(90 * time.Second)) })
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-b.done:
				return
			case <-ticker.C:
				if ws.WriteControl(websocket.PingMessage, nil, time.Now().Add(5*time.Second)) != nil {
					b.close()
					return
				}
			}
		}
	}()
	go b.run()
	return b, nil
}

func (b *bridge) close() { b.local.Close(); b.remote.Close() }
func (b *bridge) run() {
	defer close(b.done)
	defer b.close()
	written := make(chan struct{})
	go func() {
		defer close(written)
		defer b.close()
		packet := make([]byte, maxPacket)
		for {
			n, err := b.local.Read(packet)
			if err != nil {
				return
			}
			b.remote.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err = b.remote.WriteMessage(websocket.BinaryMessage, packet[:n]); err != nil {
				return
			}
		}
	}()
	for {
		kind, data, err := b.remote.ReadMessage()
		if err != nil || kind != websocket.BinaryMessage || len(data) == 0 {
			break
		}
		if _, err = b.local.Write(data); err != nil {
			break
		}
	}
	b.close()
	<-written
}

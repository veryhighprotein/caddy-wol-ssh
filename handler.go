// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 veryhighprotein

// Package sshwol provides a Caddy layer4 handler that proxies TCP connections
// to an upstream host, waking it with Wake-on-LAN when it refuses them.
package sshwol

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/dulli/caddy-wol"
	"github.com/mholt/caddy-l4/layer4"
	"go.uber.org/zap"
)

func init() {
	caddy.RegisterModule(&Handler{})
}

const (
	defaultBroadcastAddress = "255.255.255.255:9"
	defaultInterval         = 10 * time.Minute
	dialTimeout             = 2 * time.Second
	retryInterval           = time.Second
)

// Handler proxies a connection to Upstream. If dialing fails, a magic packet
// is sent and the dial retried until the upstream accepts it.
type Handler struct {
	MAC string `json:"mac,omitempty"`

	Upstream string `json:"upstream,omitempty"`

	// Broadcast address for the magic packet. Defaults to "255.255.255.255:9".
	BroadcastAddress string `json:"broadcast_address,omitempty"`

	// Minimum time between magic packets. Defaults to 10m.
	Interval caddy.Duration `json:"interval,omitempty"`

	logger          *zap.Logger
	magicPacket     []byte
	broadcastSocket net.Conn

	mu       sync.Mutex
	lastSent time.Time
}

// CaddyModule returns the Caddy module information.
func (*Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "layer4.handlers.wake_on_lan",
		New: func() caddy.Module { return new(Handler) },
	}
}

// Provision prepares the magic packet and the socket used to send it.
func (h *Handler) Provision(ctx caddy.Context) error {
	h.logger = ctx.Logger(h)

	if h.Upstream == "" {
		return fmt.Errorf("an upstream address is required")
	}
	if h.BroadcastAddress == "" {
		h.BroadcastAddress = defaultBroadcastAddress
	}
	if h.Interval <= 0 {
		h.Interval = caddy.Duration(defaultInterval)
	}

	mac, err := net.ParseMAC(h.MAC)
	if err != nil {
		return fmt.Errorf("parsing MAC address: %w", err)
	}
	h.magicPacket = wakeonlan.BuildMagicPacket(mac)

	h.broadcastSocket, err = net.Dial("udp", h.BroadcastAddress)
	if err != nil {
		return fmt.Errorf("dialing broadcast address: %w", err)
	}
	return nil
}

// Handle dials the upstream, waking the host with magic packets as needed,
// then relays the connection both ways.
func (h *Handler) Handle(cx *layer4.Connection, _ layer4.Handler) error {
	dialer := net.Dialer{Timeout: dialTimeout}
	var up net.Conn
	for {
		var err error
		up, err = dialer.DialContext(cx.Context, "tcp", h.Upstream)
		if err == nil {
			break
		}
		if ctxErr := cx.Context.Err(); ctxErr != nil {
			return ctxErr
		}
		if err := h.sendMagicPacket(cx); err != nil {
			return err
		}
		select {
		case <-cx.Context.Done():
			return cx.Context.Err()
		case <-time.After(retryInterval):
		}
	}
	defer up.Close()

	var closeOnce sync.Once
	closeConns := func() {
		closeOnce.Do(func() {
			_ = up.Close()
			_ = cx.Conn.Close()
		})
	}
	stopCancel := context.AfterFunc(cx.Context, closeConns)
	defer stopCancel()

	copyErr := make(chan error, 1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, err := io.Copy(up, cx)
		if err != nil {
			closeConns()
		}
		closeWrite(up)
		copyErr <- err
	}()

	_, upstreamErr := io.Copy(cx, up)
	if upstreamErr != nil {
		closeConns()
	}
	closeWrite(cx.Conn)
	wg.Wait()

	if err := cx.Context.Err(); err != nil {
		return err
	}
	return errors.Join(
		wrapCopyError("upstream to downstream", upstreamErr),
		wrapCopyError("downstream to upstream", <-copyErr),
	)
}

func wrapCopyError(direction string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("copying %s: %w", direction, err)
}

// closeWrite shuts the writing side of a connection, so the peer sees a FIN
// instead of a reset when this side is done, and can still send its answer.
func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

// sendMagicPacket sends the prepared packet, throttled by Interval.
func (h *Handler) sendMagicPacket(cx *layer4.Connection) error {
	h.mu.Lock()
	if err := cx.Context.Err(); err != nil {
		h.mu.Unlock()
		return err
	}
	if !h.lastSent.IsZero() && time.Since(h.lastSent) < time.Duration(h.Interval) {
		h.mu.Unlock()
		return nil
	}

	if _, err := h.broadcastSocket.Write(h.magicPacket); err != nil {
		h.mu.Unlock()
		return err
	}
	h.lastSent = time.Now()
	h.mu.Unlock()
	h.logger.Info("dispatched magic packet",
		zap.String("remote", cx.RemoteAddr().String()),
		zap.String("upstream", h.Upstream),
		zap.String("broadcast", h.BroadcastAddress),
		zap.String("mac", h.MAC),
	)
	return nil
}

// UnmarshalCaddyfile sets up the handler from Caddyfile tokens. Syntax:
//
//	wake_on_lan <mac> <upstream> [<broadcast_address>]
//
// or, equivalently:
//
//	wake_on_lan {
//		mac <mac>
//		upstream <host:port>
//		broadcast_address <ip:port>
//		interval <duration>
//	}
func (h *Handler) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next() // consume wrapper name

	if d.NextArg() {
		h.MAC = d.Val()
		if !d.NextArg() {
			return d.ArgErr()
		}
		h.Upstream = d.Val()
		if d.NextArg() {
			h.BroadcastAddress = d.Val()
		}
		if d.NextArg() {
			return d.ArgErr()
		}
	}

	for nesting := d.Nesting(); d.NextBlock(nesting); {
		switch d.Val() {
		case "mac":
			if !d.NextArg() {
				return d.ArgErr()
			}
			h.MAC = d.Val()
		case "upstream":
			if !d.NextArg() {
				return d.ArgErr()
			}
			h.Upstream = d.Val()
		case "broadcast_address":
			if !d.NextArg() {
				return d.ArgErr()
			}
			h.BroadcastAddress = d.Val()
		case "interval":
			if !d.NextArg() {
				return d.ArgErr()
			}
			dur, err := caddy.ParseDuration(d.Val())
			if err != nil {
				return d.Errf("parsing option 'interval' duration: %v", err)
			}
			h.Interval = caddy.Duration(dur)
		default:
			return d.Errf("unrecognized option '%s'", d.Val())
		}
	}

	if h.MAC == "" {
		return d.Err("missing MAC address")
	}
	if h.Upstream == "" {
		return d.Err("missing upstream address")
	}
	return nil
}

// Cleanup closes the broadcast socket.
func (h *Handler) Cleanup() error {
	if h.broadcastSocket == nil {
		return nil
	}
	return h.broadcastSocket.Close()
}

// Interface guards
var (
	_ caddy.Provisioner     = (*Handler)(nil)
	_ caddy.CleanerUpper    = (*Handler)(nil)
	_ caddyfile.Unmarshaler = (*Handler)(nil)
	_ layer4.NextHandler    = (*Handler)(nil)
)

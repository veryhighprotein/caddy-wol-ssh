// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 veryhighprotein

package sshwol

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/dulli/caddy-wol"
	"github.com/mholt/caddy-l4/layer4"
)

func TestUnmarshalCaddyfile(t *testing.T) {
	for _, tc := range []struct {
		name     string
		input    string
		mac      string
		upstream string
		bcast    string
		interval caddy.Duration
		wantErr  bool
	}{
		{
			name:     "inline mac and upstream",
			input:    `wake_on_lan aa:bb:cc:dd:ee:ff 192.168.1.100:22`,
			mac:      "aa:bb:cc:dd:ee:ff",
			upstream: "192.168.1.100:22",
		},
		{
			name:     "inline with broadcast",
			input:    `wake_on_lan aa:bb:cc:dd:ee:ff 192.168.1.100:22 192.168.1.255:9`,
			mac:      "aa:bb:cc:dd:ee:ff",
			upstream: "192.168.1.100:22",
			bcast:    "192.168.1.255:9",
		},
		{
			name: "block form",
			input: `wake_on_lan {
				mac aa:bb:cc:dd:ee:ff
				upstream 192.168.1.100:22
				broadcast_address 192.168.1.255:9
				interval 5m
			}`,
			mac:      "aa:bb:cc:dd:ee:ff",
			upstream: "192.168.1.100:22",
			bcast:    "192.168.1.255:9",
			interval: caddy.Duration(5 * time.Minute),
		},
		{
			name:    "missing mac",
			input:   `wake_on_lan`,
			wantErr: true,
		},
		{
			name:    "missing upstream",
			input:   `wake_on_lan aa:bb:cc:dd:ee:ff`,
			wantErr: true,
		},
		{
			name:    "too many args",
			input:   `wake_on_lan aa:bb:cc:dd:ee:ff 192.168.1.100:22 192.168.1.255:9 extra`,
			wantErr: true,
		},
		{
			name:    "bad interval",
			input:   "wake_on_lan {\n\tinterval bogus\n}",
			wantErr: true,
		},
		{
			name:    "unknown option",
			input:   "wake_on_lan {\n\tbogus x\n}",
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := caddyfile.NewTestDispenser(tc.input)
			var got Handler
			err := got.UnmarshalCaddyfile(d)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.MAC != tc.mac || got.Upstream != tc.upstream ||
				got.BroadcastAddress != tc.bcast || got.Interval != tc.interval {
				t.Errorf("got mac=%q upstream=%q broadcast=%q interval=%v",
					got.MAC, got.Upstream, got.BroadcastAddress, got.Interval)
			}
		})
	}
}

func TestProvisionDefaults(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	h := &Handler{MAC: "aa:bb:cc:dd:ee:ff", Upstream: "127.0.0.1:22"}
	if err := h.Provision(ctx); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if h.BroadcastAddress != defaultBroadcastAddress {
		t.Errorf("broadcast address = %q, want %q", h.BroadcastAddress, defaultBroadcastAddress)
	}
	if h.Interval != caddy.Duration(defaultInterval) {
		t.Errorf("interval = %v, want %v", h.Interval, defaultInterval)
	}
	if len(h.magicPacket) != 6+16*6 {
		t.Errorf("magic packet length = %d, want %d", len(h.magicPacket), 6+16*6)
	}
	if err := h.Cleanup(); err != nil {
		t.Errorf("unexpected cleanup error: %v", err)
	}
}

func TestProvisionErrors(t *testing.T) {
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	for _, tc := range []struct {
		name string
		new  func() Handler
	}{
		{"bad mac", func() Handler { return Handler{MAC: "not-a-mac", Upstream: "127.0.0.1:22"} }},
		{"missing upstream", func() Handler { return Handler{MAC: "aa:bb:cc:dd:ee:ff"} }},
		{"bad broadcast", func() Handler {
			return Handler{MAC: "aa:bb:cc:dd:ee:ff", Upstream: "127.0.0.1:22", BroadcastAddress: "nope"}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := tc.new()
			if err := h.Provision(ctx); err == nil {
				t.Fatal("expected error, got nil")
			}
		})
	}
}

func TestModuleID(t *testing.T) {
	var h Handler
	info := h.CaddyModule()
	if info.ID != "layer4.handlers.wake_on_lan" {
		t.Errorf("module ID = %q", info.ID)
	}
	if info.New() == nil {
		t.Error("New() returned nil")
	}
}

func TestJSONRoundTrip(t *testing.T) {
	raw := json.RawMessage(`{"mac":"aa:bb:cc:dd:ee:ff","upstream":"192.168.1.100:22","interval":300000000000}`)
	h := &Handler{}
	if err := json.Unmarshal(raw, h); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if h.MAC != "aa:bb:cc:dd:ee:ff" || h.Upstream != "192.168.1.100:22" || h.Interval != caddy.Duration(5*time.Minute) {
		t.Errorf("got %+v", h)
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return addr
}

func newTestHandler(t *testing.T, upstream string) (*Handler, net.PacketConn) {
	t.Helper()
	ln, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen packet: %v", err)
	}

	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
	})

	h := &Handler{
		MAC:              "aa:bb:cc:dd:ee:ff",
		Upstream:         upstream,
		BroadcastAddress: ln.LocalAddr().String(),
	}
	if err := h.Provision(ctx); err != nil {
		t.Fatalf("provision: %v", err)
	}
	t.Cleanup(func() { _ = h.Cleanup() })

	return h, ln
}

var wantPacket = wakeonlan.BuildMagicPacket(net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})

func TestHandleWakesDownHost(t *testing.T) {
	upstream := freePort(t)
	h, ln := newTestHandler(t, upstream)

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	cx := &layer4.Connection{Conn: c1, Context: context.Background()}

	done := make(chan error, 1)
	go func() {
		done <- h.Handle(cx, nil)
	}()

	buf := make([]byte, len(wantPacket))
	if err := ln.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	n, _, err := ln.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read magic packet: %v", err)
	}
	if !bytes.Equal(buf[:n], wantPacket) {
		t.Errorf("magic packet = %x, want %x", buf[:n], wantPacket)
	}

	if err := ln.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	if _, _, err := ln.ReadFrom(buf); err == nil {
		t.Error("second packet should have been throttled")
	}

	up, err := net.Listen("tcp", upstream)
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer up.Close()

	conn, err := up.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	defer conn.Close()

	relay(t, c2, conn)

	conn.Close()
	c2.Close()
	if err := <-done; err != nil {
		t.Fatalf("handle returned error: %v", err)
	}
}

func relay(t *testing.T, client, up net.Conn) {
	t.Helper()

	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatalf("client write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(up, buf); err != nil {
		t.Fatalf("upstream read: %v", err)
	}
	if string(buf) != "ping" {
		t.Errorf("upstream got %q, want %q", buf, "ping")
	}

	if _, err := up.Write([]byte("pong")); err != nil {
		t.Fatalf("upstream write: %v", err)
	}
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(buf) != "pong" {
		t.Errorf("client got %q, want %q", buf, "pong")
	}
}

func TestHandleNoPacketWhenUp(t *testing.T) {
	up, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer up.Close()

	h, ln := newTestHandler(t, up.Addr().String())

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	cx := &layer4.Connection{Conn: c1, Context: context.Background()}

	done := make(chan error, 1)
	go func() {
		done <- h.Handle(cx, nil)
	}()

	conn, err := up.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	defer conn.Close()

	relay(t, c2, conn)

	conn.Close()
	c2.Close()
	if err := <-done; err != nil {
		t.Fatalf("handle returned error: %v", err)
	}

	if err := ln.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	if _, _, err := ln.ReadFrom(make([]byte, len(wantPacket))); err == nil {
		t.Error("no magic packet should be sent when the upstream is up")
	}
}

func TestHandleContextCanceled(t *testing.T) {
	h, packets := newTestHandler(t, freePort(t))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	cx := &layer4.Connection{Conn: c1, Context: ctx}

	if err := h.Handle(cx, nil); err != context.Canceled {
		t.Fatalf("got %v, want context canceled", err)
	}
	if err := packets.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	if _, _, err := packets.ReadFrom(make([]byte, len(wantPacket))); err == nil {
		t.Fatal("canceled handler should not send a magic packet")
	}
}

func TestHandleContextCanceledDuringRelay(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upstream.Close()

	h, _ := newTestHandler(t, upstream.Addr().String())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	cx := &layer4.Connection{Conn: c1, Context: ctx}

	done := make(chan error, 1)
	go func() {
		done <- h.Handle(cx, nil)
	}()

	conn, err := upstream.Accept()
	if err != nil {
		t.Fatalf("accept upstream: %v", err)
	}
	defer conn.Close()
	cancel()

	select {
	case err := <-done:
		if err != context.Canceled {
			t.Fatalf("got %v, want context canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("handle did not stop after relay cancellation")
	}
}

func TestHandleReturnsCopyErrors(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upstream.Close()

	h, _ := newTestHandler(t, upstream.Addr().String())
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	cx := &layer4.Connection{Conn: readErrorConn{Conn: c1}, Context: context.Background()}

	done := make(chan error, 1)
	go func() {
		done <- h.Handle(cx, nil)
	}()

	conn, err := upstream.Accept()
	if err != nil {
		t.Fatalf("accept upstream: %v", err)
	}
	defer conn.Close()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected copy error, got nil")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("handle did not stop after copy failure")
	}
}

type readErrorConn struct {
	net.Conn
}

func (readErrorConn) Read([]byte) (int, error) {
	return 0, io.ErrClosedPipe
}

func TestSendMagicPacketWriteErrorDoesNotThrottle(t *testing.T) {
	h, _ := newTestHandler(t, freePort(t))
	if err := h.broadcastSocket.Close(); err != nil {
		t.Fatalf("close broadcast socket: %v", err)
	}

	cx := &layer4.Connection{Context: context.Background()}
	if err := h.sendMagicPacket(cx); err == nil {
		t.Fatal("expected write error, got nil")
	}
	if !h.lastSent.IsZero() {
		t.Fatalf("lastSent = %v after failed write, want zero", h.lastSent)
	}
}

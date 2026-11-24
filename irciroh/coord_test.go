package irciroh

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCoordRoundTripAndAuth(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	alice := newTestNode(t, ctx, "alice")
	bob := newTestNode(t, ctx, "bob")

	bobAddr := alice.PeerAddr(bob.ID()).WithAddrs(bob.Addr().Addrs()...)

	// No handler registered returns ErrNoCoordHandler.
	if _, err := alice.CallCoord(ctx, bobAddr, []byte("ping")); !errors.Is(err, ErrNoCoordHandler) {
		t.Fatalf("CallCoord without handler = %v, want %v", err, ErrNoCoordHandler)
	}

	// Register echo handler that verifies authenticated sender key.
	senderCh := make(chan [32]byte, 4)
	bob.SetCoordHandler(func(ctx context.Context, sender [32]byte, req []byte) ([]byte, error) {
		senderCh <- sender
		if string(req) == "fail" {
			return nil, errors.New("boom")
		}
		return append([]byte("ack:"), req...), nil
	})

	resp, err := alice.CallCoord(ctx, bobAddr, []byte("claim-task-1"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(resp, []byte("ack:claim-task-1")) {
		t.Fatalf("resp = %q, want %q", resp, "ack:claim-task-1")
	}
	if gotSender := <-senderCh; gotSender != alice.ID().Bytes() {
		t.Fatalf("sender = %x, want %x", gotSender, alice.ID().Bytes())
	}

	// Handler error is propagated back to caller.
	if _, err := alice.CallCoord(ctx, bobAddr, []byte("fail")); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("CallCoord(fail) = %v, want error containing boom", err)
	}
	<-senderCh

	// Oversize request is rejected client-side with ErrTooLarge.
	huge := make([]byte, maxCoordRequest+1)
	if _, err := alice.CallCoord(ctx, bobAddr, huge); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("CallCoord(huge) = %v, want %v", err, ErrTooLarge)
	}
}

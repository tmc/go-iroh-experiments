package irciroh

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/tmc/go-iroh/key"
)

// TestPrivateTellsASenderNobodyIsReading checks what a sender is told
// when the path to a peer works and the peer is not listening. The
// acknowledgement means the message was taken, so a receiver whose
// reader has gone away cannot send one - and before it said so, it held
// the sender until the stream died and left it with a bare EOF.
func TestPrivateTellsASenderNobodyIsReading(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	alice := newTestNode(t, ctx, "alice")
	bob := newTestNode(t, ctx, "bob")

	// Nothing ranges over bob's private messages, so fill the queue
	// behind the door the way an absent reader would.
	for len(bob.private) < cap(bob.private) {
		bob.private <- Event{Kind: Message}
	}

	err := alice.SendPrivate(ctx, bob.ID(), alice.PeerAddr(bob.ID()).WithAddrs(bob.Addr().Addrs()...), "anyone there")
	if !errors.Is(err, ErrNotReading) {
		t.Fatalf("SendPrivate to a peer that is not reading = %v, want %v", err, ErrNotReading)
	}
}

// TestPrivateConcurrent checks that private messages sent at once all
// arrive. Each is its own stream and nothing orders two of them, so the
// receiver sees their sequence numbers out of order - and while it
// demanded they advance, all but a few of forty were dropped and their
// senders told only EOF.
func TestPrivateConcurrent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	alice := newTestNode(t, ctx, "alice")
	bob := newTestNode(t, ctx, "bob")

	const n = 40
	got := make(chan string, n)
	go func() {
		for ev := range bob.Private() {
			got <- ev.Text
		}
	}()
	addr := alice.PeerAddr(bob.ID()).WithAddrs(bob.Addr().Addrs()...)
	errs := make(chan error, n)
	for i := range n {
		go func() {
			errs <- alice.SendPrivate(ctx, bob.ID(), addr, fmt.Sprint(i))
		}()
	}
	for range n {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	seen := make(map[string]bool)
	for range n {
		select {
		case s := <-got:
			if seen[s] {
				t.Errorf("message %s delivered twice", s)
			}
			seen[s] = true
		case <-ctx.Done():
			t.Fatalf("got %d of %d messages", len(seen), n)
		}
	}
}

func TestDMReplay(t *testing.T) {
	sk, err := key.GenerateSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	from := sk.Public().EndpointID()
	at := func(seq uint64) envelope {
		e, err := sign(sk, dmDomain, kindMessage, seq, "alice", "hi")
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	now := time.Now()
	r := make(dmReplay)
	for _, tt := range []struct {
		name string
		seq  uint64
		now  time.Time
		want bool
	}{
		{"first", 10, now, true},
		{"earlier, unseen", 8, now, true},
		{"later", 12, now, true},
		{"replay", 10, now, false},
		{"reordered replay", 8, now, false},
		{"after idle, forgotten", 10, now.Add(budgetIdle + time.Minute), true},
	} {
		if got := r.accept(from, at(tt.seq), tt.now); got != tt.want {
			t.Errorf("%s: accept(%d) = %v, want %v", tt.name, tt.seq, got, tt.want)
		}
	}
	if len(r) != 1 || len(r[from].seqs) != 1 {
		t.Errorf("after idle the window is %v, want one entry", r[from].seqs)
	}
}

// TestPrivateDropsASilentSender checks that a stream which starts a frame
// and never finishes it is given up on. The receiver set no deadline, so
// a sender could open streams, write a byte of each and hold a goroutine
// per stream for as long as it kept the connection alive.
func TestPrivateDropsASilentSender(t *testing.T) {
	defer func(d time.Duration) { dmTimeout = d }(dmTimeout)
	dmTimeout = 500 * time.Millisecond

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	alice := newTestNode(t, ctx, "alice")
	bob := newTestNode(t, ctx, "bob")

	conn, err := alice.ep.Connect(ctx, alice.PeerAddr(bob.ID()).WithAddrs(bob.Addr().Addrs()...), ALPN)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if _, err := stream.Write([]byte{0, 0}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := stream.Read(make([]byte, 1))
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("receiver answered half a frame")
		}
	case <-time.After(10 * dmTimeout):
		t.Fatal("receiver still holding a stream that stopped mid-frame")
	}
}

func TestSendPrivateV2PreservesMsgIDAndThread(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	alice := newTestNode(t, ctx, "alice")
	bob := newTestNode(t, ctx, "bob")

	got := make(chan Event, 4)
	go func() {
		for ev := range bob.Private() {
			got <- ev
		}
	}()

	bobAddr := alice.PeerAddr(bob.ID()).WithAddrs(bob.Addr().Addrs()...)
	rootID, err := alice.SendPrivateV2(ctx, bob.ID(), bobAddr, "hello root", WithProfile("operator"))
	if err != nil {
		t.Fatalf("SendPrivateV2 root: %v", err)
	}
	if rootID == ([32]byte{}) {
		t.Fatal("SendPrivateV2 returned zero MsgID")
	}
	ev1 := <-got
	if ev1.MsgID != rootID {
		t.Fatalf("received MsgID = %x, want %x", ev1.MsgID, rootID)
	}
	if ev1.Profile != "operator" {
		t.Fatalf("received Profile = %q, want %q", ev1.Profile, "operator")
	}
	if ev1.Kind != Message {
		t.Fatalf("received Kind = %v, want Message", ev1.Kind)
	}

	replyID, err := alice.SendPrivateV2(ctx, bob.ID(), bobAddr, "threaded reply",
		WithKind(KindNotice),
		WithReplyTo(rootID),
		WithThreadRoot(rootID),
	)
	if err != nil {
		t.Fatalf("SendPrivateV2 reply: %v", err)
	}
	ev2 := <-got
	if ev2.MsgID != replyID {
		t.Fatalf("reply MsgID = %x, want %x", ev2.MsgID, replyID)
	}
	if ev2.ReplyTo != rootID {
		t.Fatalf("reply ReplyTo = %x, want %x", ev2.ReplyTo, rootID)
	}
	if ev2.ThreadRoot != rootID {
		t.Fatalf("reply ThreadRoot = %x, want %x", ev2.ThreadRoot, rootID)
	}
	if ev2.Kind != Notice {
		t.Fatalf("reply Kind = %v, want Notice", ev2.Kind)
	}
}

func TestRetryOn0RTT(t *testing.T) {
	ctx := context.Background()

	// Retries once when the first attempt hits 0-RTT rejected.
	calls := 0
	err := retryOn0RTT(ctx, func() error {
		calls++
		if calls == 1 {
			return errors.New("read ack from ce58ef0b30: 0-RTT rejected")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("retryOn0RTT = %v, want nil", err)
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2", calls)
	}

	// Does not retry non-0-RTT errors.
	calls = 0
	want := errors.New("connection refused")
	err = retryOn0RTT(ctx, func() error {
		calls++
		return want
	})
	if !errors.Is(err, want) {
		t.Fatalf("retryOn0RTT = %v, want %v", err, want)
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1", calls)
	}
}

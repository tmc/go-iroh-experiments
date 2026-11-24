package irciroh

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/tmc/go-iroh/netaddr"
)

func TestSendV2PublicAndSealed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	alice := newTestNode(t, ctx, "alice")
	bob := newTestNode(t, ctx, "bob")
	opKey := testKey(t, 40)

	rootID := [32]byte{1, 2, 3, 4}
	replyID := [32]byte{5, 6, 7, 8}
	meta := []KV{{Key: "label", Value: "urgent"}}
	atts := []BlobRef{{
		Hash:      [32]byte{9, 10},
		Size:      128,
		Name:      "note.txt",
		MediaType: "text/plain",
		Key:       [32]byte{11, 12},
		Providers: []string{"alice"},
	}}

	t.Run("public", func(t *testing.T) {
		aliceCh, err := alice.Join(ctx, "#v2pub", nil)
		if err != nil {
			t.Fatal(err)
		}
		bobCh, err := bob.Join(ctx, "#v2pub", []netaddr.EndpointAddr{alice.Addr()})
		if err != nil {
			t.Fatal(err)
		}
		bobEvents := events(t, bobCh)

		// Announce delegation for alice signed by opKey.
		cert := DelegationCert{
			Delegate:  alice.ID().Bytes(),
			Profile:   "bot-1",
			Channels:  []string{"#v2pub"},
			NotBefore: time.Now().Add(-time.Minute).Unix(),
			NotAfter:  time.Now().Add(time.Hour).Unix(),
		}
		if err := cert.Sign(opKey); err != nil {
			t.Fatal(err)
		}
		if err := aliceCh.AnnounceDelegation(ctx, cert); err != nil {
			t.Fatal(err)
		}

		msgID, err := aliceCh.SendV2(ctx, "line 1\nline 2",
			WithKind(KindMessage),
			WithProfile("bot-1"),
			WithThreadRoot(rootID),
			WithReplyTo(replyID),
			WithMeta(meta),
			WithAttachments(atts),
		)
		if err != nil {
			t.Fatal(err)
		}

		ev := await(t, ctx, bobEvents, ofKind(Message), "bob receiving v2 public message")
		if ev.MsgID != msgID {
			t.Errorf("MsgID = %x, want %x", ev.MsgID, msgID)
		}
		if ev.Text != "line 1\nline 2" {
			t.Errorf("Text = %q, want multiline", ev.Text)
		}
		if ev.Profile != "bot-1" || ev.ThreadRoot != rootID || ev.ReplyTo != replyID {
			t.Errorf("v2 headers = (%q, %x, %x)", ev.Profile, ev.ThreadRoot, ev.ReplyTo)
		}
		if !reflect.DeepEqual(ev.Meta, meta) || !reflect.DeepEqual(ev.Attachments, atts) {
			t.Errorf("meta/atts mismatch: %+v / %+v", ev.Meta, ev.Attachments)
		}
		if ev.Operator != opKey.Public().Bytes() {
			t.Errorf("Operator = %x, want %x", ev.Operator, opKey.Public().Bytes())
		}
		if got, ok := bobCh.LookupDelegation(alice.ID()); !ok || got.Operator != opKey.Public().Bytes() {
			t.Errorf("LookupDelegation = (%+v, %v)", got, ok)
		}
	})

	t.Run("sealed", func(t *testing.T) {
		aliceCh, ticket, err := alice.Found(ctx, "#v2seal", nil)
		if err != nil {
			t.Fatal(err)
		}
		bobCh, err := bob.JoinTicket(ctx, ticket)
		if err != nil {
			t.Fatal(err)
		}
		bobEvents := events(t, bobCh)

		msgID, err := aliceCh.SendV2(ctx, "sealed\nmultiline",
			WithKind(KindEdit),
			WithProfile("editor"),
			WithThreadRoot(rootID),
			WithReplyTo(replyID),
			WithMeta(meta),
			WithAttachments(atts),
		)
		if err != nil {
			t.Fatal(err)
		}

		ev := await(t, ctx, bobEvents, ofKind(Edited), "bob receiving v3 sealed edit")
		if ev.MsgID != msgID {
			t.Errorf("MsgID = %x, want %x", ev.MsgID, msgID)
		}
		if ev.Text != "sealed\nmultiline" {
			t.Errorf("Text = %q", ev.Text)
		}
		if ev.Profile != "editor" || ev.ThreadRoot != rootID || ev.ReplyTo != replyID {
			t.Errorf("v3 headers = (%q, %x, %x)", ev.Profile, ev.ThreadRoot, ev.ReplyTo)
		}
		if !reflect.DeepEqual(ev.Meta, meta) || !reflect.DeepEqual(ev.Attachments, atts) {
			t.Errorf("meta/atts mismatch: %+v / %+v", ev.Meta, ev.Attachments)
		}
	})
}

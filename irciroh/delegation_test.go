package irciroh

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/tmc/go-iroh/key"
)

func TestDelegationCertRoundTripAndVerify(t *testing.T) {
	opKey := testKey(t, 10)
	delKey := testKey(t, 11)
	now := time.Now().Truncate(time.Second)

	cert := DelegationCert{
		Delegate:  delKey.Public().Bytes(),
		Profile:   "reviewer-1",
		Channels:  []string{"#dev", "#Ops"},
		NotBefore: now.Add(-time.Minute).Unix(),
		NotAfter:  now.Add(12 * time.Hour).Unix(),
	}
	if err := cert.Sign(opKey); err != nil {
		t.Fatal(err)
	}
	if cert.Version != delegationVersion {
		t.Fatalf("version = %d, want %d", cert.Version, delegationVersion)
	}
	if cert.Operator != opKey.Public().Bytes() {
		t.Fatalf("operator mismatch")
	}

	raw, err := cert.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeDelegationCert(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, cert) {
		t.Fatalf("round-trip mismatch:\ngot  %+v\nwant %+v", got, cert)
	}

	// Valid channel (including case-folded match) and empty channel check.
	for _, ch := range []string{"#dev", "#DEV", "#ops", ""} {
		if err := got.Verify(now, ch); err != nil {
			t.Errorf("Verify(%q) = %v, want nil", ch, err)
		}
	}

	// Wrong channel.
	if err := got.Verify(now, "#random"); !errors.Is(err, ErrDelegationChannel) {
		t.Errorf("Verify(#random) = %v, want %v", err, ErrDelegationChannel)
	}

	// Expired and not-yet-valid.
	if err := got.Verify(now.Add(13*time.Hour), "#dev"); !errors.Is(err, ErrDelegationExpired) {
		t.Errorf("Verify(expired) = %v, want %v", err, ErrDelegationExpired)
	}
	if err := got.Verify(now.Add(-2*time.Minute), "#dev"); !errors.Is(err, ErrDelegationExpired) {
		t.Errorf("Verify(before) = %v, want %v", err, ErrDelegationExpired)
	}

	// Tampered fields fail signature verification.
	tamper := func(name string, f func(*DelegationCert), want error) {
		t.Run(name, func(t *testing.T) {
			c := got
			c.Channels = append([]string(nil), got.Channels...)
			f(&c)
			if err := c.Verify(now, "#dev"); !errors.Is(err, want) {
				t.Fatalf("Verify = %v, want %v", err, want)
			}
		})
	}
	tamper("profile", func(c *DelegationCert) { c.Profile = "admin" }, ErrDelegationSignature)
	tamper("not_after", func(c *DelegationCert) { c.NotAfter += 3600 }, ErrDelegationSignature)
	tamper("channels", func(c *DelegationCert) { c.Channels = nil }, ErrDelegationSignature)
	tamper("delegate", func(c *DelegationCert) { c.Delegate = testKey(t, 12).Public().Bytes() }, ErrDelegationSignature)
	tamper("bad_version", func(c *DelegationCert) { c.Version = 2 }, ErrDelegationVersion)
}

func TestChannelDelegationLookupAndEventOperator(t *testing.T) {
	opKey := testKey(t, 20)
	delKey := testKey(t, 21)
	now := time.Now()

	c := &Channel{
		node:    &Node{},
		name:    "#dev",
		members: make(map[key.EndpointID]*member),
		lastSeq: make(seqSet),
		spent:   make(budgets),
	}

	cert := DelegationCert{
		Delegate:  delKey.Public().Bytes(),
		Profile:   "bot",
		Channels:  []string{"#dev"},
		NotBefore: now.Add(-time.Minute).Unix(),
		NotAfter:  now.Add(time.Hour).Unix(),
	}
	if err := cert.Sign(opKey); err != nil {
		t.Fatal(err)
	}
	if err := c.RecordDelegation(cert); err != nil {
		t.Fatal(err)
	}

	delID := delKey.Public().EndpointID()
	got, ok := c.LookupDelegation(delID)
	if !ok || got.Operator != opKey.Public().Bytes() {
		t.Fatalf("LookupDelegation = (%+v, %v), want operator %x", got, ok, opKey.Public().Bytes())
	}

	// Speaking under matching profile attaches Operator to Event.
	c.mu.Lock()
	evs := c.applyV2(KindMessage, "bot", "hello", delID, now, now, true, msgMeta{
		profile: "bot",
		msgID:   MsgID(testDomain, delKey.Public().Bytes(), 1),
	})
	c.mu.Unlock()

	var msgEv Event
	for _, ev := range evs {
		if ev.Kind == Message {
			msgEv = ev
		}
	}
	if msgEv.Operator != opKey.Public().Bytes() {
		t.Fatalf("Event.Operator = %x, want %x", msgEv.Operator, opKey.Public().Bytes())
	}

	// Revocation by operator clears delegation; revocation by non-operator does not.
	strangerID := testKey(t, 22).Public().EndpointID()
	c.mu.Lock()
	c.applyV2(KindRevoke, "stranger", delID.String(), strangerID, now, now, true, msgMeta{})
	c.mu.Unlock()
	if _, ok := c.LookupDelegation(delID); !ok {
		t.Fatal("stranger revoked operator's delegation")
	}

	opID := opKey.Public().EndpointID()
	c.mu.Lock()
	revEvs := c.applyV2(KindRevoke, "op", delID.String(), opID, now, now, true, msgMeta{})
	c.mu.Unlock()
	if _, ok := c.LookupDelegation(delID); ok {
		t.Fatal("operator revocation did not clear delegation")
	}
	foundRevoke := false
	for _, ev := range revEvs {
		if ev.Kind == Revoked {
			foundRevoke = true
		}
	}
	if !foundRevoke {
		t.Fatal("KindRevoke did not emit Revoked event")
	}
}

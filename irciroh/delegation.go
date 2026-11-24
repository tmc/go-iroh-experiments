package irciroh

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/postcard"
	"lukechampine.com/blake3"
)

// delegationVersion is the wire format version of a [DelegationCert].
const delegationVersion uint8 = 1

// MetaDelegation is the [KV] key used to carry a base64-encoded
// [DelegationCert] inside a v2 envelope or v3 sealed note.
const MetaDelegation = "irciroh/delegation"

// delegationDomain separates delegation certificate signatures from channel
// envelopes and direct messages.
var delegationDomain = blake3.Sum256([]byte("irciroh/delegation/v1"))

// Errors returned by [DelegationCert.Verify].
var (
	ErrDelegationVersion   = errors.New("unsupported delegation version")
	ErrDelegationSignature = errors.New("delegation signature does not verify")
	ErrDelegationExpired   = errors.New("delegation certificate expired or not yet valid")
	ErrDelegationChannel   = errors.New("delegation certificate not valid for channel")
)

// DelegationCert is an operator-signed certificate authorizing Delegate to
// act on behalf of Operator under Profile on Channels (or any channel when
// Channels is empty) during [NotBefore, NotAfter] (Unix seconds).
type DelegationCert struct {
	Version   uint8
	Operator  [32]byte
	Delegate  [32]byte
	Profile   string
	Channels  []string
	NotBefore int64
	NotAfter  int64
	Sig       [64]byte
}

func (c DelegationCert) signed() ([]byte, error) {
	b, err := postcard.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("encode delegation cert: %w", err)
	}
	msg := make([]byte, 0, len(delegationDomain)+len(b)-len(c.Sig))
	msg = append(msg, delegationDomain[:]...)
	return append(msg, b[:len(b)-len(c.Sig)]...), nil
}

// Encode returns the postcard wire encoding of c.
func (c DelegationCert) Encode() ([]byte, error) {
	b, err := postcard.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("encode delegation cert: %w", err)
	}
	return b, nil
}

// DecodeDelegationCert parses a postcard-encoded [DelegationCert].
func DecodeDelegationCert(b []byte) (DelegationCert, error) {
	var c DelegationCert
	if err := postcard.Unmarshal(b, &c); err != nil {
		return DelegationCert{}, fmt.Errorf("decode delegation cert: %w", err)
	}
	return c, nil
}

// Sign populates Version and Operator from opKey and signs c with opKey.
func (c *DelegationCert) Sign(opKey key.SecretKey) error {
	if c.Version == 0 {
		c.Version = delegationVersion
	}
	if c.Version != delegationVersion {
		return fmt.Errorf("sign delegation: version %d: %w", c.Version, ErrDelegationVersion)
	}
	if err := checkProfile(c.Profile); err != nil {
		return fmt.Errorf("sign delegation: %w", err)
	}
	if c.NotAfter < c.NotBefore {
		return fmt.Errorf("sign delegation: not_after before not_before: %w", ErrDelegationExpired)
	}
	c.Operator = opKey.Public().Bytes()
	msg, err := c.signed()
	if err != nil {
		return err
	}
	c.Sig = opKey.Sign(msg).Bytes()
	return nil
}

// Verify checks c's version, fields, validity window at now, channel scope
// (when channel is non-empty and c.Channels is non-empty), and Ed25519
// signature by Operator.
func (c DelegationCert) Verify(now time.Time, channel string) error {
	if c.Version != delegationVersion {
		return fmt.Errorf("verify delegation: version %d: %w", c.Version, ErrDelegationVersion)
	}
	if err := checkProfile(c.Profile); err != nil {
		return fmt.Errorf("verify delegation: %w", err)
	}
	pub, err := key.NewPublicKey(c.Operator)
	if err != nil {
		return fmt.Errorf("verify delegation: operator: %w", err)
	}
	if _, err := key.NewPublicKey(c.Delegate); err != nil {
		return fmt.Errorf("verify delegation: delegate: %w", err)
	}
	if c.NotAfter < c.NotBefore {
		return fmt.Errorf("verify delegation: %w", ErrDelegationExpired)
	}
	sec := now.Unix()
	if sec < c.NotBefore || sec > c.NotAfter {
		return fmt.Errorf("verify delegation: %w", ErrDelegationExpired)
	}
	if len(c.Channels) > 0 && channel != "" {
		want := Fold(channel)
		matched := false
		for _, ch := range c.Channels {
			if Fold(ch) == want {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("verify delegation for %s: %w", channel, ErrDelegationChannel)
		}
	}
	msg, err := c.signed()
	if err != nil {
		return err
	}
	if err := pub.Verify(msg, key.NewSignature(c.Sig)); err != nil {
		return fmt.Errorf("verify delegation: %w", ErrDelegationSignature)
	}
	return nil
}

// AnnounceDelegation verifies cert, caches it on c, and broadcasts it to the
// channel in a presence ping so peers can verify this delegate offline.
func (c *Channel) AnnounceDelegation(ctx context.Context, cert DelegationCert) error {
	now := time.Now()
	if err := cert.Verify(now, c.name); err != nil {
		return err
	}
	self := c.node.ID().Bytes()
	if cert.Delegate != self && cert.Operator != self {
		return fmt.Errorf("announce delegation: cert does not name local node")
	}
	raw, err := cert.Encode()
	if err != nil {
		return err
	}
	encoded := base64.RawStdEncoding.EncodeToString(raw)

	c.mu.Lock()
	if c.delegations == nil {
		c.delegations = make(map[key.EndpointID]DelegationCert)
	}
	delegateID := key.UncheckedEndpointID(cert.Delegate)
	c.delegations[delegateID] = cert
	if cert.Delegate == self {
		cp := cert
		c.localDelegation = &cp
	}
	text := ""
	if c.set && c.subject != "" {
		text = topicMark + c.subject
	}
	c.mu.Unlock()

	_, _, err = c.broadcastV2(ctx, sendConfig{
		kind: KindPing,
		meta: []KV{{Key: MetaDelegation, Value: encoded}},
	}, text)
	return err
}

// RecordDelegation verifies cert for c and caches it locally without
// broadcasting.
func (c *Channel) RecordDelegation(cert DelegationCert) error {
	if err := cert.Verify(time.Now(), c.name); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.delegations == nil {
		c.delegations = make(map[key.EndpointID]DelegationCert)
	}
	c.delegations[key.UncheckedEndpointID(cert.Delegate)] = cert
	return nil
}

// LookupDelegation returns the verified, currently valid [DelegationCert]
// cached for delegate on c, if any.
func (c *Channel) LookupDelegation(delegate key.EndpointID) (DelegationCert, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lookupDelegationLocked(delegate, time.Now())
}

// lookupDelegationLocked returns a valid cached delegation for delegate at now.
// The caller holds c.mu.
func (c *Channel) lookupDelegationLocked(delegate key.EndpointID, now time.Time) (DelegationCert, bool) {
	if c.delegations == nil {
		return DelegationCert{}, false
	}
	cert, ok := c.delegations[delegate]
	if !ok {
		return DelegationCert{}, false
	}
	if err := cert.Verify(now, c.name); err != nil {
		delete(c.delegations, delegate)
		return DelegationCert{}, false
	}
	return cert, true
}

// RevokeDelegation broadcasts a signed [KindRevoke] envelope revoking delegate
// and drops any matching local cache entry signed by this node.
func (c *Channel) RevokeDelegation(ctx context.Context, delegate key.EndpointID) error {
	self := c.node.ID().Bytes()
	c.mu.Lock()
	if cert, ok := c.delegations[delegate]; ok && cert.Operator == self {
		delete(c.delegations, delegate)
	}
	c.mu.Unlock()
	_, err := c.SendV2(ctx, delegate.String(), WithKind(KindRevoke))
	return err
}

// absorbDelegation inspects meta for a [MetaDelegation] entry, verifies it,
// and caches it if signed by or for from. The caller holds c.mu.
func (c *Channel) absorbDelegation(from key.EndpointID, meta []KV, now time.Time) {
	for _, kv := range meta {
		if kv.Key != MetaDelegation {
			continue
		}
		raw, err := base64.RawStdEncoding.DecodeString(kv.Value)
		if err != nil {
			continue
		}
		cert, err := DecodeDelegationCert(raw)
		if err != nil {
			continue
		}
		if cert.Delegate != from.Bytes() && cert.Operator != from.Bytes() {
			continue
		}
		if err := cert.Verify(now, c.name); err != nil {
			continue
		}
		if c.delegations == nil {
			c.delegations = make(map[key.EndpointID]DelegationCert)
		}
		c.delegations[key.UncheckedEndpointID(cert.Delegate)] = cert
	}
}

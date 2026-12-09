package irohtspolicy

import (
	"testing"

	"tailscale.com/tailcfg"
)

const testCap tailcfg.PeerCapability = "example.com/cap/iroh"

func capMap(values ...string) tailcfg.PeerCapMap {
	cm := tailcfg.PeerCapMap{}
	for _, v := range values {
		cm[testCap] = append(cm[testCap], tailcfg.RawMessage(v))
	}
	return cm
}

const (
	gossipALPN = "/iroh-gossip/1"
	blobsALPN  = "/iroh-bytes/4"
)

func TestGrantAllows(t *testing.T) {
	gossipOps := `{"alpns":["/iroh-gossip/1"],"topics":["irc:#ops"]}`
	blobsGet := `{"alpns":["/iroh-bytes/4"],"ops":["blobs/get"]}`
	tests := []struct {
		name string
		cm   tailcfg.PeerCapMap
		req  Request
		want bool
	}{
		{"no capability", nil, Request{ALPN: gossipALPN}, false},
		{"other capability", tailcfg.PeerCapMap{"example.com/cap/other": {tailcfg.RawMessage(gossipOps)}}, Request{ALPN: gossipALPN}, false},
		{"empty value list", tailcfg.PeerCapMap{testCap: nil}, Request{ALPN: gossipALPN}, false},
		{"alpn granted", capMap(gossipOps), Request{ALPN: gossipALPN}, true},
		{"alpn not granted", capMap(gossipOps), Request{ALPN: blobsALPN}, false},
		{"empty request alpn", capMap(gossipOps), Request{}, false},
		{"topic granted", capMap(gossipOps), Request{ALPN: gossipALPN, Topic: "irc:#ops"}, true},
		{"topic not granted", capMap(gossipOps), Request{ALPN: gossipALPN, Topic: "irc:#dev"}, false},
		{"op not granted", capMap(gossipOps), Request{ALPN: gossipALPN, Op: "blobs/get"}, false},
		{"op granted", capMap(blobsGet), Request{ALPN: blobsALPN, Op: "blobs/get"}, true},
		{"empty ops field", capMap(`{"alpns":["/iroh-bytes/4"],"ops":[]}`), Request{ALPN: blobsALPN, Op: "blobs/get"}, false},
		{"second value", capMap(gossipOps, blobsGet), Request{ALPN: blobsALPN, Op: "blobs/get"}, true},
		{"repeated value", capMap(gossipOps, gossipOps), Request{ALPN: gossipALPN, Topic: "irc:#ops"}, true},
		// The fields of two values are never merged: the topic appears only
		// beside gossip, the op only beside blobs.
		{"cross-value request denied", capMap(gossipOps, blobsGet), Request{ALPN: gossipALPN, Op: "blobs/get", Topic: "irc:#ops"}, false},
		{"cross-value topic denied", capMap(`{"alpns":["/iroh-gossip/1"]}`, `{"alpns":["/iroh-bytes/4"],"topics":["irc:#ops"]}`), Request{ALPN: gossipALPN, Topic: "irc:#ops"}, false},
		{"unknown field value skipped", capMap(`{"alpns":["/iroh-gossip/1"],"future":true}`), Request{ALPN: gossipALPN}, false},
		{"unknown field skips only its value", capMap(`{"alpns":["/iroh-gossip/1"],"future":true}`, blobsGet), Request{ALPN: blobsALPN, Op: "blobs/get"}, true},
		{"wrong case field skipped", capMap(`{"ALPNS":["/iroh-gossip/1"]}`), Request{ALPN: gossipALPN}, false},
		{"repeated member", capMap(`{"alpns":["/iroh-bytes/4"],"alpns":["/iroh-gossip/1"]}`), Request{ALPN: gossipALPN}, false},
		{"no alpns", capMap(`{"ops":["blobs/get"]}`), Request{ALPN: blobsALPN, Op: "blobs/get"}, false},
		{"null value", capMap(`null`), Request{ALPN: gossipALPN}, false},
		{"not an object", capMap(`["/iroh-gossip/1"]`), Request{ALPN: gossipALPN}, false},
		{"trailing data", capMap(`{"alpns":["/iroh-gossip/1"]}{}`), Request{ALPN: gossipALPN}, false},
		{"wildcard alpn", capMap(`{"alpns":["*"]}`), Request{ALPN: "*"}, false},
		{"wildcard topic", capMap(`{"alpns":["/iroh-gossip/1"],"topics":["irc:*"]}`), Request{ALPN: gossipALPN}, false},
		{"empty entry", capMap(`{"alpns":[""]}`), Request{ALPN: gossipALPN}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g, _ := Parse(tt.cm, testCap)
			if got := g.Allows(tt.req); got != tt.want {
				t.Fatalf("Allows(%+v) = %v, want %v (grant: %v)", tt.req, got, tt.want, g)
			}
		})
	}
}

func TestParseErrors(t *testing.T) {
	cm := capMap(
		`{"alpns":["/iroh-gossip/1"]}`,
		`{"alpns":["/iroh-gossip/1"],"future":true}`,
		`{"ops":["x"]}`,
		`not json`,
	)
	g, errs := Parse(cm, testCap)
	if len(errs) != 3 {
		t.Fatalf("Parse returned %d errors, want 3: %v", len(errs), errs)
	}
	if g.IsZero() {
		t.Fatal("Parse dropped the good value")
	}
	if !g.Allows(Request{ALPN: gossipALPN}) {
		t.Fatal("good value does not allow its ALPN")
	}
}

func TestZeroGrant(t *testing.T) {
	var g Grant
	if !g.IsZero() || g.Allows(Request{ALPN: gossipALPN}) {
		t.Fatal("zero Grant allows something")
	}
}

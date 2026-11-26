package torrentiroh

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

// testEndpointAddr returns a deterministic endpoint address for tests.
func testEndpointAddr(t *testing.T, seed byte, port uint16) netaddr.EndpointAddr {
	t.Helper()
	var raw [key.PublicKeySize]byte
	for i := range raw {
		raw[i] = seed + byte(i)
	}
	id := key.NewSecretKey(raw).Public().EndpointID()
	return netaddr.NewEndpointAddr(id).WithIP(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port))
}

// TestMagnetGolden pins the URI form. A magnet is what users copy between
// machines, so its encoding is a compatibility surface, not an internal
// detail.
func TestMagnetGolden(t *testing.T) {
	var hash blobs.Hash
	for i := range hash {
		hash[i] = byte(i)
	}
	m := Magnet{Manifest: hash}
	const want = "iroh-torrent:aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq"
	if got := m.String(); got != want {
		t.Fatalf("Magnet.String() = %q, want %q", got, want)
	}
	got, err := ParseMagnet(want)
	if err != nil {
		t.Fatalf("ParseMagnet: %v", err)
	}
	if got.Manifest != hash {
		t.Fatalf("round trip changed the manifest hash")
	}
}

func TestMagnetRoundTrip(t *testing.T) {
	var hash blobs.Hash
	for i := range hash {
		hash[i] = byte(255 - i)
	}
	m := Magnet{
		Manifest:    hash,
		Trackers:    []netaddr.EndpointAddr{testEndpointAddr(t, 1, 4001), testEndpointAddr(t, 9, 4002)},
		DisplayName: "a name with spaces & symbols",
	}
	got, err := ParseMagnet(m.String())
	if err != nil {
		t.Fatalf("ParseMagnet(%q): %v", m.String(), err)
	}
	if got.Manifest != m.Manifest {
		t.Errorf("manifest hash changed")
	}
	if got.DisplayName != m.DisplayName {
		t.Errorf("DisplayName = %q, want %q", got.DisplayName, m.DisplayName)
	}
	if len(got.Trackers) != len(m.Trackers) {
		t.Fatalf("got %d trackers, want %d", len(got.Trackers), len(m.Trackers))
	}
	for i := range got.Trackers {
		if got.Trackers[i].ID != m.Trackers[i].ID {
			t.Errorf("tracker %d id changed", i)
		}
		if got.Trackers[i].String() != m.Trackers[i].String() {
			t.Errorf("tracker %d = %v, want %v", i, got.Trackers[i], m.Trackers[i])
		}
	}
}

// TestMagnetDisplayNameSubstitution is the point of separating identity from
// presentation: a magnet whose display name has been replaced still names the
// same bytes, and the name never becomes part of what is fetched.
func TestMagnetDisplayNameSubstitution(t *testing.T) {
	var hash blobs.Hash
	hash[0] = 7
	honest := Magnet{Manifest: hash, DisplayName: "holiday-photos"}
	text := honest.String()
	substituted := strings.Replace(text, "dn=holiday-photos", "dn=totally-not-malware", 1)
	if substituted == text {
		t.Fatal("test did not substitute the display name")
	}
	got, err := ParseMagnet(substituted)
	if err != nil {
		t.Fatalf("ParseMagnet: %v", err)
	}
	if got.Manifest != honest.Manifest {
		t.Fatal("substituting the display name changed content identity")
	}
	if got.DisplayName != "totally-not-malware" {
		t.Fatalf("DisplayName = %q", got.DisplayName)
	}
}

// TestMagnetBareHash accepts a bare hash, because local configuration may
// supply the trackers.
func TestMagnetBareHash(t *testing.T) {
	var hash blobs.Hash
	hash[31] = 3
	m := Magnet{Manifest: hash}
	bare := strings.TrimPrefix(m.String(), MagnetScheme+":")
	got, err := ParseMagnet(bare)
	if err != nil {
		t.Fatalf("ParseMagnet(%q): %v", bare, err)
	}
	if got.Manifest != hash {
		t.Fatal("bare hash did not parse to the same manifest")
	}
}

func TestParseMagnetRejects(t *testing.T) {
	var hash blobs.Hash
	base := Magnet{Manifest: hash, Trackers: []netaddr.EndpointAddr{testEndpointAddr(t, 1, 1)}}
	tracker := strings.SplitN(base.String(), "?", 2)[1]
	hashText := strings.TrimPrefix(strings.SplitN(base.String(), "?", 2)[0], MagnetScheme+":")

	many := make([]string, 0, MaxMagnetTrackers+1)
	for i := range MaxMagnetTrackers + 1 {
		m := Magnet{Manifest: hash, Trackers: []netaddr.EndpointAddr{testEndpointAddr(t, byte(i+1), uint16(i+1))}}
		many = append(many, strings.SplitN(m.String(), "?", 2)[1])
	}

	tests := []struct {
		name string
		text string
	}{
		{"wrong scheme", "magnet:" + hashText},
		{"invalid base32", MagnetScheme + ":not!base32"},
		{"uppercase hash", MagnetScheme + ":" + strings.ToUpper(hashText)},
		{"short hash", MagnetScheme + ":aaaa"},
		{"missing hash", MagnetScheme + ":?" + tracker},
		{"unknown parameter", MagnetScheme + ":" + hashText + "?xx=1"},
		{"parameter with no value", MagnetScheme + ":" + hashText + "?tr"},
		{"duplicate tracker", MagnetScheme + ":" + hashText + "?" + tracker + "&" + tracker},
		{"too many trackers", MagnetScheme + ":" + hashText + "?" + strings.Join(many, "&")},
		{"repeated display name", MagnetScheme + ":" + hashText + "?dn=a&dn=b"},
		{"oversized magnet", MagnetScheme + ":" + hashText + "?dn=" + strings.Repeat("x", MaxMagnetBytes)},
		{"trailing data on a tracker", MagnetScheme + ":" + hashText + "?" + tracker + "AAAA"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParseMagnet(tt.text); err == nil {
				t.Fatalf("ParseMagnet accepted %s", tt.name)
			}
		})
	}
}

// TestParseMagnetDoesNotDial is a structural check: parsing must be a pure
// function of the text, so a magnet from anywhere can be inspected before any
// network decision is made.
func TestParseMagnetDoesNotDial(t *testing.T) {
	addr := testEndpointAddr(t, 5, 9)
	var hash blobs.Hash
	m := Magnet{Manifest: hash, Trackers: []netaddr.EndpointAddr{addr}}
	got, err := ParseMagnet(m.String())
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Trackers[0].IPAddrs()) != 1 {
		t.Fatalf("tracker lost its address hint")
	}
	if got.Trackers[0].IPAddrs()[0].Port() != 9 {
		t.Fatalf("tracker address = %v", got.Trackers[0].IPAddrs()[0])
	}
}

// TestEndpointAddrEncoding covers the tracker hint encoding directly,
// including a relay address and the empty address set.
func TestEndpointAddrEncoding(t *testing.T) {
	bare := netaddr.NewEndpointAddr(testEndpointAddr(t, 3, 1).ID)
	relay, err := netaddr.ParseRelayURL("https://relay.example/")
	if err != nil {
		t.Fatal(err)
	}
	withRelay := bare.WithRelayURL(relay).WithIP(netip.AddrPortFrom(netip.MustParseAddr("::1"), 4242))

	for _, addr := range []netaddr.EndpointAddr{bare, withRelay} {
		got, err := decodeEndpointAddr(encodeEndpointAddr(addr))
		if err != nil {
			t.Fatalf("decode %v: %v", addr, err)
		}
		if got.String() != addr.String() {
			t.Errorf("round trip = %v, want %v", got, addr)
		}
	}
	if _, err := decodeEndpointAddr(nil); err == nil {
		t.Error("decodeEndpointAddr accepted empty input")
	}
	bad := encodeEndpointAddr(withRelay)
	bad[0] = 9
	if _, err := decodeEndpointAddr(bad); err == nil {
		t.Error("decodeEndpointAddr accepted an unknown version")
	}
}

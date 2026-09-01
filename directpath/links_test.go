package directpath

import "testing"

func TestInterfaceKind(t *testing.T) {
	tests := []struct {
		name        string
		thunderbolt map[string]bool
		want        LinkKind
		ok          bool
	}{
		{name: "AWDL", want: AWDL, ok: true},
		{name: "awdl0", want: AWDL, ok: true},
		{name: "thunderbolt0", want: Thunderbolt, ok: true},
		{name: "bridge0", thunderbolt: map[string]bool{"bridge0": true}, want: Thunderbolt, ok: true},
		{name: "en0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := interfaceKind(tt.name, tt.thunderbolt)
			if got != tt.want || ok != tt.ok {
				t.Fatalf("interfaceKind(%q) = (%q, %t), want (%q, %t)", tt.name, got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestRenegotiator(t *testing.T) {
	available := func(kind LinkKind, iface, addr string) Link {
		return Link{Kind: kind, Interface: iface, Addresses: []string{addr}, State: Available}
	}
	local := Inventory{Links: []Link{available(AWDL, "awdl0", "fe80::1/64")}}
	remote := Inventory{Links: []Link{available(AWDL, "awdl0", "fe80::2/64")}}
	var r Renegotiator

	tests := []struct {
		name    string
		local   Inventory
		remote  Inventory
		want    LinkKind
		wantNil bool
		changed bool
	}{
		{name: "initial AWDL", local: local, remote: remote, want: AWDL, changed: true},
		{name: "unchanged", local: local, remote: remote, want: AWDL},
		{
			name:    "upgrade Thunderbolt",
			local:   Inventory{Links: []Link{available(AWDL, "awdl0", "fe80::1/64"), available(Thunderbolt, "bridge0", "10.0.0.1/24")}},
			remote:  Inventory{Links: []Link{available(AWDL, "awdl0", "fe80::2/64"), available(Thunderbolt, "bridge0", "10.0.0.2/24")}},
			want:    Thunderbolt,
			changed: true,
		},
		{
			name:    "upgrade RDMA",
			local:   Inventory{Links: []Link{available(Thunderbolt, "bridge0", "10.0.0.1/24"), available(RDMA, "rdma0", "10.1.0.1/24")}},
			remote:  Inventory{Links: []Link{available(Thunderbolt, "bridge0", "10.0.0.2/24"), available(RDMA, "rdma0", "10.1.0.2/24")}},
			want:    RDMA,
			changed: true,
		},
		{
			name:    "no common path",
			local:   Inventory{Links: []Link{available(Thunderbolt, "bridge0", "10.0.0.1/24")}},
			remote:  Inventory{Links: []Link{available(AWDL, "awdl0", "fe80::2/64")}},
			wantNil: true,
			changed: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, changed := r.Reconcile(tt.local, tt.remote)
			if changed != tt.changed {
				t.Fatalf("changed = %t, want %t", changed, tt.changed)
			}
			if tt.wantNil {
				if got != nil {
					t.Fatalf("selection = %#v, want nil", got)
				}
				return
			}
			if got == nil || got.Kind != tt.want {
				t.Fatalf("selection = %#v, want %q", got, tt.want)
			}
		})
	}
}

func TestHasLinkKind(t *testing.T) {
	links := []Link{{Kind: AWDL}}
	if !hasLinkKind(links, AWDL) {
		t.Fatal("hasLinkKind(AWDL) = false, want true")
	}
	if hasLinkKind(links, Thunderbolt) {
		t.Fatal("hasLinkKind(Thunderbolt) = true, want false")
	}
}

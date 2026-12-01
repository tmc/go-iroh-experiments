package irohtailnet

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

func shared(login string) *apitype.WhoIsResponse {
	r := user(login)
	r.Node.Sharer = 77
	r.Node.StableID = "nShared"
	return r
}

func TestCheck(t *testing.T) {
	who := fakeWhoIs{
		"100.64.0.1:1": user("alice@example.com"),
		"100.64.0.2:1": shared("carol@other.example"),
		"100.64.0.3:1": func() *apitype.WhoIsResponse {
			r := shared("dave@other.example")
			r.Node.Tags = []string{"tag:agents"}
			return r
		}(),
		"100.64.0.4:1": user("alice+ops@example.com"),
		"100.64.0.5:1": user("al ice@example.com"),
		"100.64.0.6:1": {Node: &tailcfg.Node{Name: "funnel."}},
		"100.64.0.7:1": tagged("tagged-devices", "tag:agentirc-pod"),
	}
	tests := []struct {
		name  string
		allow Allowlist
		addr  string
		want  bool
	}{
		{"listed login", Allowlist{"alice@example.com"}, "100.64.0.1:1", true},
		{"shared-in, unlisted", Allowlist{"alice@example.com"}, "100.64.0.2:1", false},
		{"shared-in, listed exactly", Allowlist{"carol@other.example"}, "100.64.0.2:1", true},
		{"shared-in by its tag", Allowlist{"tag:agents"}, "100.64.0.3:1", false},
		{"login with +", Allowlist{"alice+ops@example.com", "alice@example.com"}, "100.64.0.4:1", false},
		{"login with space", Allowlist{"al ice@example.com"}, "100.64.0.5:1", false},
		{"no user, no tags", Allowlist{"alice@example.com", "tag:agentirc-pod"}, "100.64.0.6:1", false},
		{"tagged pod by tag", Allowlist{"tag:agentirc-pod"}, "100.64.0.7:1", true},
		{"tagged pod vs placeholder login", Allowlist{"tagged-devices"}, "100.64.0.7:1", false},
		{"lookup fails", Allowlist{"alice@example.com"}, "100.64.0.99:1", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := &Admit{WhoIs: who, Allow: tt.allow}
			_, err := a.Check(context.Background(), tt.addr)
			if got := err == nil; got != tt.want {
				t.Fatalf("Check = %v, want allowed=%v", err, tt.want)
			}
		})
	}
}

func TestValidLogin(t *testing.T) {
	tests := []struct {
		login string
		want  bool
	}{
		{"alice@example.com", true},
		{"a.l_i-ce@ex-ample.co.uk", true},
		{"octocat@github", true},
		{"alice+ops@example.com", false},
		{"alice", false},
		{"@example.com", false},
		{"alice@", false},
		{"al ice@example.com", false},
		{"alice@exa_mple.com", false},
		{"álice@example.com", false},
		{"alice@example.com@x", false},
	}
	for _, tt := range tests {
		if got := ValidLogin(tt.login); got != tt.want {
			t.Errorf("ValidLogin(%q) = %v, want %v", tt.login, got, tt.want)
		}
	}
}

func TestAllowlistValidate(t *testing.T) {
	tests := []struct {
		allow Allowlist
		ok    bool
	}{
		{Allowlist{"alice@example.com", "tag:agentirc-pod"}, true},
		{nil, false},
		{Allowlist{"*@example.com"}, false},
		{Allowlist{"tag:"}, false},
		{Allowlist{"tag:a*"}, false},
		{Allowlist{"alice+x@example.com"}, false},
	}
	for _, tt := range tests {
		if err := tt.allow.Validate(); (err == nil) != tt.ok {
			t.Errorf("Validate(%q) = %v, want ok=%v", tt.allow, err, tt.ok)
		}
	}
}

func TestCheckEnv(t *testing.T) {
	for _, v := range []string{"TS_AUTHKEY", "TS_AUTH_KEY", "TS_CLIENT_SECRET"} {
		getenv := func(k string) string {
			if k == v {
				return "tskey-auth-secret"
			}
			return ""
		}
		err := CheckEnv(getenv)
		if err == nil || !strings.Contains(err.Error(), v) {
			t.Errorf("CheckEnv with %s set = %v", v, err)
		}
		if err != nil && strings.Contains(err.Error(), "tskey-auth-secret") {
			t.Errorf("CheckEnv error repeats the key: %v", err)
		}
	}
	if err := CheckEnv(func(string) string { return "" }); err != nil {
		t.Errorf("CheckEnv with nothing set = %v", err)
	}
}

func TestBindings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "tailnet-bindings")
	b, err := OpenBindings(path)
	if err != nil {
		t.Fatal(err)
	}
	alice := Identity{Login: "alice@example.com", StableID: "nA"}
	if err := b.Bind(alice, "ep1"); err != nil {
		t.Fatalf("first use: %v", err)
	}
	if err := b.Bind(alice, "ep1"); err != nil {
		t.Fatalf("same endpoint: %v", err)
	}
	if err := b.Bind(alice, "ep2"); !errors.Is(err, ErrBindingMismatch) {
		t.Fatalf("other endpoint: err = %v, want ErrBindingMismatch", err)
	}
	// A second device of the same login gets a binding of its own.
	if err := b.Bind(Identity{Login: "alice@example.com", StableID: "nB"}, "ep2"); err != nil {
		t.Fatalf("second device: %v", err)
	}
	pod := Identity{Tags: []string{"tag:agentirc-pod"}, StableID: "nP"}
	for _, ep := range []string{"ep3", "ep4"} {
		if err := b.Bind(pod, ep); err != nil {
			t.Fatalf("tagged device with %s: %v", ep, err)
		}
	}
	if err := b.Bind(Identity{Login: "bob@example.com"}, "ep5"); err == nil {
		t.Fatal("device with no stable ID was bound")
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("bindings file mode = %v, want 0600", fi.Mode().Perm())
	}
	// Reopened, the binding holds.
	b2, err := OpenBindings(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := b2.Bind(alice, "ep2"); !errors.Is(err, ErrBindingMismatch) {
		t.Fatalf("after reopen: err = %v, want ErrBindingMismatch", err)
	}
}

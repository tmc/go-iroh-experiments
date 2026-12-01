package main

import (
	"io"
	"testing"
)

func TestParse(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr bool
	}{
		{"listen", []string{"listen", "-allow", "alice@example.com"}, false},
		{"listen tag", []string{"listen", "-allow", "tag:server, bob@example.com"}, false},
		{"empty allow", []string{"listen"}, true},
		{"blank allow", []string{"listen", "-allow", " , "}, true},
		{"dial", []string{"dial", "-allow", "a@b", "-id", "x", "-peer", "100.64.0.1:7447"}, false},
		{"dial without peer", []string{"dial", "-allow", "a@b", "-id", "x"}, true},
		{"no subcommand", nil, true},
		{"bad port", []string{"listen", "-allow", "a@b", "-port", "70000"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := parse(tt.args, io.Discard)
			if (err != nil) != tt.wantErr {
				t.Fatalf("parse(%q) error = %v, wantErr %v", tt.args, err, tt.wantErr)
			}
		})
	}
}

func TestCheckEnv(t *testing.T) {
	for _, k := range []string{"TS_AUTHKEY", "TS_AUTH_KEY", "TS_CLIENT_SECRET"} {
		env := map[string]string{k: "tskey-x"}
		if err := checkEnv(func(s string) string { return env[s] }); err == nil {
			t.Errorf("checkEnv allowed %s", k)
		}
	}
	if err := checkEnv(func(string) string { return "" }); err != nil {
		t.Errorf("checkEnv on a clean environment: %v", err)
	}
}

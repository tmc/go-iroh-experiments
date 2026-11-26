package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/tmc/go-iroh-experiments/agreementiroh"
	"github.com/tmc/go-iroh/key"
)

func runKey(args []string) error {
	fs := newFlagSet("key")
	file := fs.String("file", "node.key", "secret key file to create or read")
	fs.Parse(args)

	sk, err := loadOrCreateKey(*file)
	if err != nil {
		return err
	}
	fmt.Println(sk.Public().EndpointID())
	return nil
}

// loadOrCreateKey reads the hex-encoded endpoint seed in file, creating a
// new key if the file does not exist.
func loadOrCreateKey(file string) (key.SecretKey, error) {
	data, err := os.ReadFile(file)
	switch {
	case err == nil:
		sk, err := key.ParseSecretKey(strings.TrimSpace(string(data)))
		if err != nil {
			return key.SecretKey{}, fmt.Errorf("read key %s: %w", file, err)
		}
		return sk, nil
	case !os.IsNotExist(err):
		return key.SecretKey{}, fmt.Errorf("read key %s: %w", file, err)
	}
	sk, err := key.GenerateSecretKey()
	if err != nil {
		return key.SecretKey{}, err
	}
	seed := sk.Bytes()
	if err := os.WriteFile(file, fmt.Appendf(nil, "%x\n", seed[:]), 0o600); err != nil {
		return key.SecretKey{}, fmt.Errorf("write key %s: %w", file, err)
	}
	return sk, nil
}

func runGenesis(args []string) error {
	fs := newFlagSet("genesis")
	name := fs.String("name", "agreementiroh/log", "log name")
	stakes := fs.String("stake", "", `stake table, "endpointid=units,endpointid=units,..."`)
	out := fs.String("o", "", "write to this file instead of standard output")
	fs.Parse(args)

	stake, err := parseStake(*stakes)
	if err != nil {
		return err
	}
	g := agreementiroh.Genesis{Name: *name, Stake: stake}
	if err := g.Check(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(g, "", "\t")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if *out == "" {
		_, err = os.Stdout.Write(data)
		return err
	}
	return os.WriteFile(*out, data, 0o644)
}

func parseStake(s string) (agreementiroh.Stake, error) {
	if strings.TrimSpace(s) == "" {
		return nil, fmt.Errorf("no -stake given")
	}
	stake := make(agreementiroh.Stake)
	for field := range strings.SplitSeq(s, ",") {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		name, units, ok := strings.Cut(field, "=")
		if !ok {
			return nil, fmt.Errorf("stake entry %q is not id=units", field)
		}
		id, err := key.ParseEndpointID(strings.TrimSpace(name))
		if err != nil {
			return nil, fmt.Errorf("stake entry %q: %w", field, err)
		}
		w, err := strconv.ParseUint(strings.TrimSpace(units), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("stake entry %q: %w", field, err)
		}
		stake[id] = w
	}
	return stake, nil
}

func readGenesis(file string) (agreementiroh.Genesis, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return agreementiroh.Genesis{}, fmt.Errorf("read genesis: %w", err)
	}
	var g agreementiroh.Genesis
	if err := json.Unmarshal(data, &g); err != nil {
		return agreementiroh.Genesis{}, fmt.Errorf("parse genesis %s: %w", file, err)
	}
	return g, g.Check()
}

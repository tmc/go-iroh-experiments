// Mkkeys writes keys.go: the signed-note verifier keys of Sigstore's Rekor
// v2 transparency log and of the witnesses that cosign its checkpoints.
//
// Usage:
//
//	go run ./internal/mkkeys [-o keys.go]
//
// The log key is the PKIX_ED25519 transparency log key in Sigstore's TUF
// trusted_root.json, re-encoded as a signed-note verifier key (algorithm 1,
// key id SHA-256(name || "\n" || 0x01 || key)[:4]). Each witness key is
// read from that witness's own published configuration page, where it is
// already a verifier key with the cosignature/v1 algorithm 4; mkkeys checks
// the declared key id against the key material and fails rather than
// writing a key it could not confirm.
//
// Mkkeys needs network access. It is not run by the tests.
package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// trustedRootURL is Sigstore's trusted root, the TUF target that carries
// the transparency log keys.
const trustedRootURL = "https://raw.githubusercontent.com/sigstore/root-signing/main/targets/trusted_root.json"

// origin is the checkpoint origin of the log to emit keys for. It is the
// scheme-less base URL of the log, per the tlog-tiles spec.
const origin = "log2025-1.rekor.sigstore.dev"

// witnessPages are the witnesses observed cosigning the log's checkpoints
// and the pages on which each publishes its own verifier key.
var witnessPages = []struct{ name, url string }{
	{"witness.stagemole.eu", "https://witness.stagemole.eu/"},
	{"staging.witness.transparency.goog/ring-any-bells", "https://staging.witness.transparency.goog/ring-any-bells"},
	{"witness.navigli.sunlight.geomys.org", "https://witness.navigli.sunlight.geomys.org/"},
}

func main() {
	log.SetFlags(0)
	log.SetPrefix("mkkeys: ")
	out := flag.String("o", "keys.go", "file to write")
	flag.Parse()

	logKey, base, err := fetchLogKey()
	if err != nil {
		log.Fatal(err)
	}
	witnesses := make([]witness, 0, len(witnessPages))
	for _, w := range witnessPages {
		vkey, err := fetchWitnessKey(w.name, w.url)
		if err != nil {
			log.Fatal(err)
		}
		witnesses = append(witnesses, witness{name: w.name, url: w.url, vkey: vkey})
	}
	if err := os.WriteFile(*out, source(logKey, base, witnesses), 0o644); err != nil {
		log.Fatal(err)
	}
}

type witness struct{ name, url, vkey string }

// fetchLogKey returns the log's signed-note verifier key and read base from
// Sigstore's trusted root.
func fetchLogKey() (vkey, base string, err error) {
	body, err := get(trustedRootURL)
	if err != nil {
		return "", "", err
	}
	var root struct {
		Tlogs []struct {
			BaseURL   string `json:"baseUrl"`
			PublicKey struct {
				RawBytes   string `json:"rawBytes"`
				KeyDetails string `json:"keyDetails"`
			} `json:"publicKey"`
		} `json:"tlogs"`
	}
	if err := json.Unmarshal(body, &root); err != nil {
		return "", "", fmt.Errorf("parse trusted root: %w", err)
	}
	for _, t := range root.Tlogs {
		if strings.TrimSuffix(strings.TrimPrefix(t.BaseURL, "https://"), "/") != origin {
			continue
		}
		if t.PublicKey.KeyDetails != "PKIX_ED25519" {
			return "", "", fmt.Errorf("log %s uses %s, want PKIX_ED25519", origin, t.PublicKey.KeyDetails)
		}
		spki, err := base64.StdEncoding.DecodeString(t.PublicKey.RawBytes)
		if err != nil {
			return "", "", fmt.Errorf("decode log key: %w", err)
		}
		// An Ed25519 SubjectPublicKeyInfo is a 12-byte prefix followed by
		// the 32-byte key.
		if len(spki) != 44 {
			return "", "", fmt.Errorf("log key is %d bytes, want a 44-byte Ed25519 SPKI", len(spki))
		}
		key := spki[12:]
		return fmt.Sprintf("%s+%08x+%s", origin, keyID(origin, 1, key),
			base64.StdEncoding.EncodeToString(append([]byte{1}, key...))), strings.TrimSuffix(t.BaseURL, "/") + "/", nil
	}
	return "", "", fmt.Errorf("trusted root has no log with base URL for %s", origin)
}

// vkeyRE matches a signed-note verifier key on a witness's page.
var vkeyRE = regexp.MustCompile(`([A-Za-z0-9./_-]+)\+([0-9a-f]{8})\+([A-Za-z0-9+/=]+)`)

// fetchWitnessKey returns the cosignature/v1 verifier key the witness named
// name publishes at url.
func fetchWitnessKey(name, url string) (string, error) {
	body, err := get(url)
	if err != nil {
		return "", err
	}
	page := strings.ReplaceAll(string(body), "&#43;", "+")
	for _, m := range vkeyRE.FindAllStringSubmatch(page, -1) {
		if m[1] != name {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(m[3])
		if err != nil || len(raw) != 33 || raw[0] != 4 {
			continue // an ML-DSA key, or not a key at all
		}
		declared, err := strconv.ParseUint(m[2], 16, 32)
		if err != nil {
			continue
		}
		if got := keyID(name, 4, raw[1:]); got != uint32(declared) {
			return "", fmt.Errorf("witness %s publishes key id %s but its key material hashes to %08x", name, m[2], got)
		}
		return m[0], nil
	}
	return "", fmt.Errorf("no cosignature/v1 key for %s at %s", name, url)
}

// keyID computes a signed-note key id.
func keyID(name string, alg byte, key []byte) uint32 {
	h := sha256.New()
	io.WriteString(h, name+"\n")
	h.Write([]byte{alg})
	h.Write(key)
	return binary.BigEndian.Uint32(h.Sum(nil))
}

// get fetches one URL.
func get(url string) ([]byte, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %s: status %d", url, resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", url, err)
	}
	return body, nil
}

// source renders keys.go.
func source(logKey, base string, witnesses []witness) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, `// Code generated by internal/mkkeys. DO NOT EDIT.

package sigstoreiroh

//go:generate go run ./internal/mkkeys -o keys.go

// Verifier keys for Sigstore's Rekor v2 transparency log, fetched %s.
//
// RekorKey is the PKIX_ED25519 log key from Sigstore's TUF trusted root,
// %s,
// re-encoded as a signed-note verifier key.
const (
	// RekorOrigin is the log's checkpoint origin line.
	RekorOrigin = %q

	// RekorBase is the log's HTTP read base.
	RekorBase = %q

	// RekorKey is the log's signed-note verifier key.
	RekorKey = %q
)

// RekorWitnessKeys are the cosignature/v1 verifier keys of the witnesses
// observed cosigning the log's checkpoints, each read from that witness's
// own published configuration. A checkpoint is fresh when enough of them
// have cosigned it recently; see [Policy].
var RekorWitnessKeys = []string{
`, time.Now().UTC().Format(time.DateOnly), trustedRootURL, origin, base, logKey)
	for _, w := range witnesses {
		fmt.Fprintf(&b, "\t// %s\n\t%q,\n", w.url, w.vkey)
	}
	b.WriteString("}\n")
	return []byte(b.String())
}

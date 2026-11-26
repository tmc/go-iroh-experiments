package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/tmc/go-iroh-experiments/sigstoreiroh"
	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"github.com/tmc/go-iroh/blobs"
)

// swarmHead joins the swarm, waits for a peer announcement, verifies it
// against the policy, and returns the peer's index and the accepted head.
// A client answers from a peer's manifest without mirroring anything
// itself, which is the point: searching a 90-million-entry log must not
// require holding it.
func swarmHead(ctx context.Context, c *config) (*node, *sigstoreiroh.Index, tlogiroh.Checkpoint, []sigstoreiroh.Cosignature, error) {
	if c.ticket == "" {
		return nil, nil, tlogiroh.Checkpoint{}, nil, errors.New("-ticket is required: a swarm query is answered by a peer")
	}
	n, err := join(ctx, c)
	if err != nil {
		return nil, nil, tlogiroh.Checkpoint{}, nil, err
	}
	updates := events(ctx, n.topic)
	deadline := time.After(c.wait)
	var a sigstoreiroh.Announcement
	for a.Note == nil {
		select {
		case e, ok := <-updates:
			if !ok {
				n.close()
				return nil, nil, tlogiroh.Checkpoint{}, nil, errors.New("gossip topic closed")
			}
			if e.announcement != nil {
				a = *e.announcement
			}
		case <-ctx.Done():
			n.close()
			return nil, nil, tlogiroh.Checkpoint{}, nil, ctx.Err()
		case <-deadline:
			n.close()
			return nil, nil, tlogiroh.Checkpoint{}, nil, fmt.Errorf("no peer announced a checkpoint within %v", c.wait)
		}
	}
	policy, err := c.policy()
	if err != nil {
		n.close()
		return nil, nil, tlogiroh.Checkpoint{}, nil, err
	}
	cp, cosigs, err := policy.Open(a.Note)
	if err != nil {
		n.close()
		return nil, nil, tlogiroh.Checkpoint{}, nil, err
	}
	index, err := sigstoreiroh.OpenIndex(ctx, n.dial(), a.Manifest, cp.Tree.N)
	if err != nil {
		n.close()
		return nil, nil, tlogiroh.Checkpoint{}, nil, err
	}
	return n, index, cp, cosigs, nil
}

// runStatus prints the head, its witness freshness, and, when a peer
// announced one, the manifest root that peer derived.
func runStatus(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	var c config
	c.flags(fs)
	fs.Parse(args)
	if c.ticket == "" {
		// With no peer to ask, report what the origin says and what its
		// witnesses prove about it. The manifest is a swarm fact and
		// stays unknown.
		policy, err := c.policy()
		if err != nil {
			return err
		}
		msg, err := sigstoreiroh.HTTPFetcher{Base: c.base}.Fetch(ctx, "checkpoint")
		if err != nil {
			return err
		}
		cp, cosigs, err := policy.Open(msg)
		if err != nil {
			return err
		}
		printHead(cp, cosigs, blobs.Hash{})
		return nil
	}
	n, index, cp, cosigs, err := swarmHead(ctx, &c)
	if err != nil {
		return err
	}
	defer n.close()
	printHead(cp, cosigs, index.Root())
	return nil
}

// printHead reports one checkpoint.
func printHead(cp tlogiroh.Checkpoint, cosigs []sigstoreiroh.Cosignature, manifest blobs.Hash) {
	fmt.Printf("origin:   %s\n", cp.Origin)
	fmt.Printf("size:     %d\n", cp.Tree.N)
	fmt.Printf("root:     %v\n", cp.Tree.Hash)
	if manifest != (blobs.Hash{}) {
		fmt.Printf("manifest: %v\n", manifest)
	}
	newest := time.Time{}
	for _, w := range cosigs {
		fmt.Printf("witness:  %s cosigned %v ago\n", w.Name, time.Since(w.Time).Round(time.Second))
		if w.Time.After(newest) {
			newest = w.Time
		}
	}
	if newest.IsZero() {
		fmt.Println("freshness: unwitnessed")
		return
	}
	fmt.Printf("freshness: newest cosignature %v old\n", time.Since(newest).Round(time.Second))
}

// runSearch answers an artifact digest lookup from a peer's derived index.
func runSearch(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("search", flag.ExitOnError)
	var c config
	c.flags(fs)
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("search: one hex sha256 digest argument is required")
	}
	digest, err := hex.DecodeString(fs.Arg(0))
	if err != nil || len(digest) != 32 {
		return fmt.Errorf("search: %q is not a hex sha256 digest", fs.Arg(0))
	}
	n, index, cp, _, err := swarmHead(ctx, &c)
	if err != nil {
		return err
	}
	defer n.close()
	result, err := sigstoreiroh.Search(ctx, index, cp.Tree, sigstoreiroh.DigestKey(digest))
	if err != nil {
		return err
	}
	for _, hit := range result.Hits {
		fmt.Printf("%d\t%s\n", hit.Index, hit.Entry)
	}
	if len(result.Hits) == 0 {
		fmt.Printf("not found in tree size %d, manifest %v\n", result.Size, result.Manifest)
	}
	return nil
}

// bundle is the part of a Sigstore bundle that names its log entries.
type bundle struct {
	VerificationMaterial struct {
		TlogEntries []struct {
			LogIndex          string `json:"logIndex"`
			CanonicalizedBody string `json:"canonicalizedBody"`
		} `json:"tlogEntries"`
	} `json:"verificationMaterial"`
}

// runVerify checks the log entries a Sigstore bundle names against the
// swarm, proving each one's inclusion in the accepted tree.
func runVerify(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	var c config
	c.flags(fs)
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("verify: one bundle argument is required")
	}
	data, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	var b bundle
	if err := json.Unmarshal(data, &b); err != nil {
		return fmt.Errorf("parse bundle: %w", err)
	}
	if len(b.VerificationMaterial.TlogEntries) == 0 {
		return errors.New("verify: the bundle names no transparency log entries")
	}
	n, index, cp, _, err := swarmHead(ctx, &c)
	if err != nil {
		return err
	}
	defer n.close()
	for _, e := range b.VerificationMaterial.TlogEntries {
		var logIndex int64
		if _, err := fmt.Sscan(e.LogIndex, &logIndex); err != nil {
			return fmt.Errorf("bundle log index %q: %w", e.LogIndex, err)
		}
		entry, err := sigstoreiroh.Entry(ctx, index, cp.Tree, logIndex)
		if err != nil {
			return err
		}
		fmt.Printf("entry %d included in the signed tree of size %d\n", logIndex, cp.Tree.N)
		if e.CanonicalizedBody == "" {
			continue
		}
		body, err := base64.StdEncoding.DecodeString(e.CanonicalizedBody)
		if err != nil {
			return fmt.Errorf("bundle entry %d body: %w", logIndex, err)
		}
		if string(body) != string(entry) {
			return fmt.Errorf("bundle entry %d does not match the log entry", logIndex)
		}
		fmt.Printf("entry %d matches the bundle's canonicalized body\n", logIndex)
	}
	return nil
}

// runTrustedRoot points a Sigstore trusted root at a local gateway.
func runTrustedRoot(args []string) error {
	fs := flag.NewFlagSet("trustedroot", flag.ExitOnError)
	origin := fs.String("origin", sigstoreiroh.RekorOrigin, "checkpoint origin of the log to redirect")
	listen := fs.String("listen", "127.0.0.1:8100", "gateway address to point the trusted root at")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("trustedroot: one trusted_root.json argument is required")
	}
	data, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	out, err := sigstoreiroh.RewriteTrustedRoot(data, *origin, "http://"+*listen)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(out)
	return err
}

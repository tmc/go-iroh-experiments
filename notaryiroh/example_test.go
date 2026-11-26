package notaryiroh_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"log"

	"github.com/tmc/go-iroh-experiments/notaryiroh"
	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"golang.org/x/mod/sumdb/note"
)

// Example signs a file, has one notary review it, records both in a
// transparency log, and assesses the result the way Gatekeeper would.
// Gossip, witnesses, and remote sources follow the shapes in the package
// documentation; this runs entirely in memory.
func Example() {
	ctx := context.Background()
	const origin = "example.org/notary"

	// The log operator signs checkpoints with a note key.
	skey, vkey, err := note.GenerateKey(rand.Reader, origin)
	if err != nil {
		log.Fatal(err)
	}
	signer, _ := note.NewSigner(skey)

	logOp, err := tlogiroh.NewOperator(origin, signer)
	if err != nil {
		log.Fatal(err)
	}
	op := &notaryiroh.Operator{Log: logOp}

	// The developer computes the file's identity and signs it.
	file := []byte("#!/bin/sh\necho hello\n")
	id, err := notaryiroh.ReadIdentity(bytes.NewReader(file), int64(len(file)))
	if err != nil {
		log.Fatal(err)
	}
	devKey, _ := key.GenerateSecretKey()
	sig, err := notaryiroh.Sign(id, devKey)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("format:", id.Format)

	// The developer offers the bytes as an iroh blob and submits them.
	store, _ := blobs.NewMemStore()
	blobHash, err := store.Add(file)
	if err != nil {
		log.Fatal(err)
	}
	sub, err := notaryiroh.NewSubmission(id, blobHash.Bytes(), devKey)
	if err != nil {
		log.Fatal(err)
	}
	offer := blobs.NewTicket(netaddr.NewEndpointAddr(devKey.Public().EndpointID()), blobHash, blobs.Raw)

	// One notary fetches, scans, and records a verdict.
	notaryKey, _ := key.GenerateSecretKey()
	notary := &notaryiroh.Notary{
		Key:     notaryKey,
		Scanner: notaryiroh.BlobScanner{},
		Fetch: func(ctx context.Context, t blobs.Ticket) ([]byte, error) {
			return blobs.ReadBlob(ctx, store, t.Hash())
		},
	}
	verdict, err := notary.Review(ctx, sub, offer.String())
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("verdict: allow=%v %s\n", verdict.Allow, verdict.Reason)

	op.Append(ctx, notaryiroh.Record{Submission: &sub}, nil)
	op.Append(ctx, notaryiroh.Record{Verdict: &verdict}, nil)

	// An assessor mirrors the log, takes the ticket, and applies its policy.
	policy := notaryiroh.Policy{
		Origin:      origin,
		OperatorKey: vkey,
		Notaries:    []key.PublicKey{notaryKey.Public()},
		NotaryK:     1,
	}
	logPolicy, err := policy.Log()
	if err != nil {
		log.Fatal(err)
	}
	mirror := notaryiroh.NewMirror(tlogiroh.NewClient(logPolicy, logOp.Source()))
	if err := mirror.Sync(ctx); err != nil {
		log.Fatal(err)
	}
	ticket, err := mirror.Ticket(id.CDHash, policy)
	if err != nil {
		log.Fatal(err)
	}
	assessor := &notaryiroh.Assessor{Policy: policy, Revocations: mirror}
	fmt.Print(assessor.Assess(id, sig, ticket))
	// Output:
	// format: sha256
	// verdict: allow=true scanned
	// identity: ok
	// developer signature: ok
	// log checkpoint: ok
	// inclusion proofs: ok
	// notary verdicts: ok
	// revocation: ok
}

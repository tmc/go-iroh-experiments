package agreementiroh

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"github.com/tmc/go-iroh/key"
	"golang.org/x/mod/sumdb/note"
)

// ErrThreshold reports a certificate whose votes do not reach the final
// threshold.
var ErrThreshold = errors.New("agreementiroh: certificate below the final threshold")

// maxCertificateVotes bounds a decoded certificate. One account votes at
// most once, so a certificate can never hold more votes than there are
// staked accounts; this is a loose cap on what a message may claim.
const maxCertificateVotes = 4096

// A Certificate is a block's authority: the final-step committee votes for
// its hash, together with the round and the seed they were drawn against.
// It replaces the operator signature of an ordinary transparency log.
//
// Seed is a claim, not evidence. A verifier must know the round's true
// seed independently and refuse a certificate that names another one:
// sortition is a function of the seed, so an attacker free to choose it
// can search for a seed under which its own accounts make a committee.
// [VerifyChain] derives the seed from the chain; [Node] derives it from
// the block it is extending.
type Certificate struct {
	Round uint64
	Seed  [32]byte
	Block [32]byte
	Votes []Vote
}

// Weight returns the total number of sub-users voting in the certificate.
// It does not verify anything; use VerifyCertificate.
func (c Certificate) Weight() uint64 {
	var total uint64
	for _, v := range c.Votes {
		total += v.J
	}
	return total
}

// VerifyCertificate checks that cert finalizes blockHash: every vote is a
// signed final-step vote for that hash in cert's round, drawn by a distinct
// staked account against cert's seed, and their weights reach the final
// threshold.
//
// VerifyCertificate takes cert.Seed on trust; see [Certificate].
func VerifyCertificate(stake Stake, p Params, cert Certificate, blockHash [32]byte) error {
	if cert.Block != blockHash {
		return fmt.Errorf("agreementiroh: certificate names block %x, want %x", cert.Block[:8], blockHash[:8])
	}
	seen := make(map[key.EndpointID]bool, len(cert.Votes))
	var weight uint64
	for i, v := range cert.Votes {
		switch {
		case v.Round != cert.Round:
			return fmt.Errorf("agreementiroh: certificate vote %d is for round %d, want %d", i, v.Round, cert.Round)
		case v.Step != StepFinal:
			return fmt.Errorf("agreementiroh: certificate vote %d is for step %d, want the final step", i, v.Step)
		case v.Value != blockHash:
			return fmt.Errorf("agreementiroh: certificate vote %d is for another block", i)
		case seen[v.Voter]:
			return fmt.Errorf("agreementiroh: certificate counts account %v twice", v.Voter.Short())
		}
		j, err := v.Verify(stake, p, cert.Seed)
		if err != nil {
			return fmt.Errorf("agreementiroh: certificate vote %d: %w", i, err)
		}
		seen[v.Voter] = true
		weight += j
	}
	if weight < p.FinalThreshold() {
		return fmt.Errorf("%w: have %d, need %d", ErrThreshold, weight, p.FinalThreshold())
	}
	return nil
}

// VerifyChain checks that cert finalizes a run of consecutive blocks: the
// last block of chain is the one cert names, and every earlier block is its
// predecessor. It is how a tentative block becomes final. A round that ends
// tentative has no certificate of its own, and the node that committed it
// does not report it final until a later round does; that later
// certificate, plus the Prev links, is the evidence.
//
// VerifyChain derives the seed the certificate must have been drawn
// against rather than trusting cert.Seed: from the genesis when the chain
// starts at round one, and from the previous block otherwise. A run of one
// block that does not start at round one carries no such anchor, and
// VerifyChain rejects it; hand it the block before as well.
func VerifyChain(g Genesis, p Params, cert Certificate, chain []Block) error {
	if len(chain) == 0 {
		return errors.New("agreementiroh: empty chain")
	}
	for i := 1; i < len(chain); i++ {
		if chain[i].Round != chain[i-1].Round+1 {
			return fmt.Errorf("agreementiroh: round %d follows round %d", chain[i].Round, chain[i-1].Round)
		}
		if chain[i].Prev != chain[i-1].Hash() {
			return fmt.Errorf("agreementiroh: block of round %d does not extend round %d", chain[i].Round, chain[i-1].Round)
		}
	}
	last := chain[len(chain)-1]
	var seed [32]byte
	switch {
	case len(chain) > 1:
		seed = chain[len(chain)-2].Seed
	case last.Round == 1:
		seed = g.Seed()
	default:
		return fmt.Errorf("agreementiroh: cannot anchor the seed of round %d from one block", last.Round)
	}
	if chain[0].Round == 1 && chain[0].Prev != g.Hash() {
		return errors.New("agreementiroh: chain does not start at the genesis")
	}
	if cert.Round != last.Round {
		return fmt.Errorf("agreementiroh: certificate is for round %d, chain ends at round %d", cert.Round, last.Round)
	}
	if cert.Seed != seed {
		return fmt.Errorf("agreementiroh: certificate names another round's seed")
	}
	return VerifyCertificate(g.Stake, p, cert, last.Hash())
}

// MarshalBinary encodes the certificate.
func (c Certificate) MarshalBinary() ([]byte, error) {
	buf := appendU64(nil, c.Round)
	buf = append(buf, c.Seed[:]...)
	buf = append(buf, c.Block[:]...)
	buf = appendU64(buf, uint64(len(c.Votes)))
	for _, v := range c.Votes {
		data, err := v.MarshalBinary()
		if err != nil {
			return nil, err
		}
		buf = appendBytes(buf, data)
	}
	return buf, nil
}

// UnmarshalBinary decodes a certificate encoded by MarshalBinary.
func (c *Certificate) UnmarshalBinary(data []byte) error {
	var (
		f   []byte
		n   uint64
		err error
	)
	if c.Round, data, err = readU64(data); err != nil {
		return fmt.Errorf("agreementiroh: certificate round: %w", err)
	}
	if f, data, err = readFixed(data, 32); err != nil {
		return fmt.Errorf("agreementiroh: certificate seed: %w", err)
	}
	c.Seed = [32]byte(f)
	if f, data, err = readFixed(data, 32); err != nil {
		return fmt.Errorf("agreementiroh: certificate block: %w", err)
	}
	c.Block = [32]byte(f)
	if n, data, err = readU64(data); err != nil {
		return fmt.Errorf("agreementiroh: certificate vote count: %w", err)
	}
	if n > maxCertificateVotes {
		return fmt.Errorf("agreementiroh: certificate claims %d votes, the limit is %d", n, maxCertificateVotes)
	}
	// Grow as the votes decode rather than from the claimed count, which a
	// short message can otherwise inflate.
	c.Votes = nil
	for i := range n {
		if f, data, err = readBytes(data); err != nil {
			return fmt.Errorf("agreementiroh: certificate vote %d: %w", i, err)
		}
		var v Vote
		if err := v.UnmarshalBinary(f); err != nil {
			return err
		}
		c.Votes = append(c.Votes, v)
	}
	if len(data) != 0 {
		return fmt.Errorf("agreementiroh: certificate has %d trailing bytes", len(data))
	}
	return nil
}

// Note keys.
//
// tlogiroh clients understand an operator signature and K witness
// cosignatures, not stake-weighted certificates. The adapter below is the
// bridge: the log key is derived from the genesis, so every node signs a
// checkpoint identically and the signature carries no authority of its own,
// and a node that has verified a certificate cosigns the checkpoint with
// its own endpoint key, exactly as a tlogiroh witness would. A client with
// K=1 therefore trusts one node's certificate check; the certificate blob
// is published alongside so anyone can redo it with VerifyCertificate,
// which is the authoritative rule.

// algEd25519 is note's Ed25519 algorithm identifier.
const algEd25519 = 1

func noteKeyHash(name string, pub []byte) uint32 {
	h := sha256.New()
	h.Write([]byte(name))
	h.Write([]byte("\n"))
	h.Write(pub)
	return binary.BigEndian.Uint32(h.Sum(nil))
}

func noteSigner(name string, seed [32]byte) (note.Signer, error) {
	pub := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
	h := noteKeyHash(name, append([]byte{algEd25519}, pub...))
	priv := base64.StdEncoding.EncodeToString(append([]byte{algEd25519}, seed[:]...))
	s, err := note.NewSigner(fmt.Sprintf("PRIVATE+KEY+%s+%08x+%s", name, h, priv))
	if err != nil {
		return nil, fmt.Errorf("agreementiroh: note signer %q: %w", name, err)
	}
	return s, nil
}

func noteVerifier(name string, pub ed25519.PublicKey) (note.Verifier, error) {
	encoded := append([]byte{algEd25519}, pub...)
	h := noteKeyHash(name, encoded)
	v, err := note.NewVerifier(fmt.Sprintf("%s+%08x+%s", name, h, base64.StdEncoding.EncodeToString(encoded)))
	if err != nil {
		return nil, fmt.Errorf("agreementiroh: note verifier %q: %w", name, err)
	}
	return v, nil
}

// logKeyName is the note key name of the log itself, and accountKeyName the
// name of one account's cosigning key.
func logKeyName(g Genesis) string { return g.Origin() }

func accountKeyName(g Genesis, id key.EndpointID) string {
	return g.Origin() + "/" + id.Z32()
}

// LogSigner returns the log's checkpoint signer. Its seed is derived from
// the genesis, so every node holds it and its signature attests only that
// the checkpoint belongs to this log.
func LogSigner(g Genesis) (note.Signer, error) {
	return noteSigner(logKeyName(g), derive("agreementiroh/v1/logkey", g.Hash(), 0))
}

// LogVerifier returns the verifier matching LogSigner.
func LogVerifier(g Genesis) (note.Verifier, error) {
	seed := derive("agreementiroh/v1/logkey", g.Hash(), 0)
	return noteVerifier(logKeyName(g), ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey))
}

// AccountSigner returns the checkpoint cosigner of the account holding sk.
func AccountSigner(g Genesis, sk key.SecretKey) (note.Signer, error) {
	seed := sk.Bytes()
	return noteSigner(accountKeyName(g, sk.Public().EndpointID()), seed)
}

// AccountVerifier returns the verifier matching AccountSigner.
func AccountVerifier(g Genesis, id key.EndpointID) (note.Verifier, error) {
	return noteVerifier(accountKeyName(g, id), id.PublicKey().Ed25519())
}

// Policy returns a tlogiroh policy for the log: checkpoints named by the
// genesis origin, signed by the log key, and cosigned by at least k staked
// accounts. k is a count of accounts, not of stake-weighted sub-users; the
// stake-weighted rule lives in VerifyCertificate.
func Policy(g Genesis, k int) (tlogiroh.Policy, error) {
	operator, err := LogVerifier(g)
	if err != nil {
		return tlogiroh.Policy{}, err
	}
	ids := slices.SortedFunc(maps.Keys(g.Stake), func(a, b key.EndpointID) int { return a.Compare(b) })
	witnesses := make([]note.Verifier, 0, len(ids))
	for _, id := range ids {
		v, err := AccountVerifier(g, id)
		if err != nil {
			return tlogiroh.Policy{}, err
		}
		witnesses = append(witnesses, v)
	}
	return tlogiroh.NewPolicy(g.Origin(), operator, witnesses, k)
}

// SignCheckpoint returns the signed checkpoint note for checkpoint: the log
// key's signature plus the cosignature of the account holding sk. Call it
// only after VerifyCertificate has accepted the block's certificate; the
// cosignature is the node's statement that it did.
func SignCheckpoint(g Genesis, sk key.SecretKey, checkpoint []byte) ([]byte, error) {
	logKey, err := LogSigner(g)
	if err != nil {
		return nil, err
	}
	account, err := AccountSigner(g, sk)
	if err != nil {
		return nil, err
	}
	msg, err := note.Sign(&note.Note{Text: string(checkpoint)}, logKey, account)
	if err != nil {
		return nil, fmt.Errorf("agreementiroh: sign checkpoint: %w", err)
	}
	return msg, nil
}

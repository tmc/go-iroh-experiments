# timeiroh: witnessed time and a verifiable ordering clock

Status: specification for an original experiment in go-iroh-experiments.
Module path `github.com/tmc/go-iroh-experiments/timeiroh`.

## Question

Every log in this repository can be frozen: `tlogiroh` checkpoints carry
no timestamp, `sumdbiroh/DESIGN.md` names the freeze attack as its main
open problem, and cache expiry in the proposed prompt cache has no clock
to expire against. Rekor solves it with witnesses whose cosignatures
carry a timestamp (`sigstoreiroh` verifies those). Can a swarm provide
time that no single party controls, in two forms:

1. **Wall time, witnessed**: a statement "it is at least T" that K of N
   independent witnesses signed, usable to bound the age of any
   checkpoint or ticket; Roughtime's idea without Roughtime's servers.
2. **Ordering, verifiable**: a Proof of History ticker (Solana's hash
   chain) that stamps events with a position anyone can verify in
   parallel, giving "A happened before B" and "at least this much
   sequential work elapsed" without any signature or agreement;

and can the two be pinned to each other, so a PoH position maps to a
witnessed wall-time interval?

## Reused modules

- `tlogiroh` for the C2SP checkpoint and cosignature formats; the
  witness role here is `tlogiroh.Witness` extended with a timestamp
  (C2SP `cosignature/v1`, exactly as `sigstoreiroh` implements it on
  branch `sigstoreiroh`; copy that encoding, do not import the module).
- go-iroh `gossip` for requests and responses, `key` for signatures.

## Part 1: witnessed time

### Timestamp signature

A witness signs `Timestamp{ Witness; Time i64 (unix seconds); Nonce [32]byte; Sig }`
over `"timeiroh/timestamp/v1\n" + time + "\n" + nonce`. A client that
supplies a fresh random nonce and receives K such signatures with times
within a spread bound has a proof that time is at least
`min(times)` and was observed no earlier than the nonce was created
(Roughtime's freshness argument). Without a nonce, a timestamp is a
proof that time is at least T, which is all a checkpoint age bound
needs.

### Cosigning checkpoints

`Witness.Cosign(checkpointNote)` returns the note with a timestamped
cosignature line in C2SP `cosignature/v1` format. `Age(note, keys, k)`
returns the age of the checkpoint as of the K-th newest witness
timestamp, or an error if fewer than K verify. `tlogiroh.Policy` gains
nothing; instead this module provides `Fresh(policy, maxAge) func(msg
[]byte) error` that a `tlogiroh` client can call before `Update`, and
`sumdbiroh`'s M2 milestone is this function.

### Protocol

Requests and responses on gossip topic
`blake3("timeiroh/v1\n" + service name)`: `Req{Nonce}` and
`Resp{Timestamp}`. Witnesses answer every request; the client keeps the
first K valid responses. A witness also publishes an unsolicited
`Timestamp` every `Interval` (default 10 s) with a zero nonce so passive
observers can bound time without asking.

Clock discipline: a witness uses its local clock; the experiment does not
synchronize clocks. A client's spread bound (default 5 s) rejects
outliers; a witness whose timestamps are consistently outside the spread
of the others is reported by `status`, not slashed.

## Part 2: Proof of History ticker

### Chain

```
tick_0 = H(genesis)
tick_i = H(tick_{i-1})                         plain tick
tick_i = H(tick_{i-1} || event)                tick with an event mixed in
```

H is SHA-256 (hardware-accelerated; the point is that each tick depends
on the previous one, so N ticks take at least N sequential hash
evaluations on the fastest machine). A `Ticker` runs the chain as fast as
it can, records `Entry{ Index u64; Hash [32]byte; Event []byte (nil for
plain) }` every `Batch` ticks (default 4096) and for every event, and
publishes `Segment{ From, To u64; Entries []Entry; Sig }` on the topic.
Anyone verifies a segment by rehashing it, and a large history is
verified in parallel by splitting on recorded entries.

### Events

`Ticker.Record(event []byte) (Entry, error)` mixes an event into the next
tick and returns its position. Events are hashes of things: a checkpoint,
a blob, a gossip message. Order between two recorded events is their
index order and is provable to anyone with the chain between them.

### Pinning to wall time

The ticker periodically records a witnessed `Timestamp` as an event. A
verifier who has the chain and the witness keys can then say: event at
index i lies between witnessed times T_a and T_b (the nearest recorded
timestamps on each side), and at least (i − a) sequential hashes were
computed after T_a. `Locate(chain, i) (Interval, error)` implements that.
The ticker's honesty is not assumed: a ticker that lies about wall time
is caught by the witness signatures, and a ticker that skips ticks cannot
produce a valid chain; the only thing it can do is run slower than it
claims, which bounds nothing in the wrong direction.

### Rate calibration

`Calibrate()` measures the local hash rate for `Batch` ticks and reports
it; the README states the measured rate on this machine and the caveat
that a faster machine can only shorten the lower bound on elapsed time,
never lengthen it. Ticks-per-second are not a clock; witnessed timestamps
are.

## API

```go
type Timestamp struct{ Witness key.EndpointID; Time int64; Nonce [32]byte; Sig key.Signature }
func Sign(sk key.SecretKey, t time.Time, nonce [32]byte) Timestamp
func (t Timestamp) Verify() error

type Witness struct{ ... }
func NewWitness(sk key.SecretKey, clock func() time.Time) *Witness
func (w *Witness) Run(ctx context.Context, topic *gossip.Topic, interval time.Duration) error
func (w *Witness) Cosign(note []byte) ([]byte, error)          // cosignature/v1 line

type Client struct{ ... }
func NewClient(topic *gossip.Topic, witnesses []key.EndpointID, k int, spread time.Duration) *Client
func (c *Client) Now(ctx context.Context) (Proof, error)         // nonce round trip; Proof{Timestamps, Lower time.Time}
func (c *Client) Observed() (Proof, bool)                        // from passive timestamps
func Age(note []byte, witnesses []key.EndpointID, k int) (time.Duration, error)
func Fresh(witnesses []key.EndpointID, k int, maxAge time.Duration) func(note []byte) error

type Ticker struct{ ... }
func NewTicker(sk key.SecretKey, genesis [32]byte, batch uint64) *Ticker
func (t *Ticker) Run(ctx context.Context, topic *gossip.Topic) error
func (t *Ticker) Record(event []byte) (Entry, error)
func VerifySegment(prev Entry, seg Segment) error
func Locate(chain []Entry, timestamps []Timestamp, i uint64) (Interval, error)
```

## Command

```
time-iroh witness -key file [-interval 10s]                  # prints ticket
time-iroh now     -ticket t -witness id,id,... -k 2           # nonce round trip; prints lower bound and proof
time-iroh age     -ticket t -witness ... -k 2 <checkpoint>    # age of a cosigned checkpoint
time-iroh tick    -key file -ticket t [-batch 4096]           # run a PoH ticker pinned by the witnesses on the topic
time-iroh locate  -ticket t <index>                           # wall-time interval for a PoH position
time-iroh calibrate
```

## Tests

- `timestamp_test.go`: sign, verify, tamper, nonce binding.
- `cosign_test.go`: cosignature/v1 line round trip matches the encoding
  in `sigstoreiroh` (share a fixture: a real Rekor checkpoint with its
  witness lines, verified with the witness's published key if available,
  else a self-generated fixture); `Age` with K of N; `Fresh` accepts
  within window, rejects outside.
- `client_test.go`: three witnesses with injected clocks; `Now` with K=2
  returns min of the two used; one witness 30 s off is excluded by the
  spread; fewer than K responses errors.
- `poh_test.go`: chain verify; a skipped tick is detected; events are
  ordered; `Locate` returns the right interval with timestamps at known
  indexes; parallel verification of a 1M-tick chain matches sequential.
- `network_test.go`: three witnesses, one ticker, one client on loopback;
  `Now` completes; a `tlogiroh` operator publishes a checkpoint, the
  witnesses cosign with timestamps, `Fresh(maxAge=2s)` accepts, then with
  injected clocks advanced 10 s a re-check rejects; the ticker records
  the checkpoint hash and `Locate` brackets it between two witnessed
  timestamps.
- `example_test.go`: package `Example` bounding the age of a checkpoint.

## Non-goals

Clock synchronization, NTP or Roughtime wire compatibility, a witness
network with membership rules (use `sortitioniroh` for that later),
leader schedules or anything else from Solana beyond the hash chain, and
any claim that tick rate measures time. Document each in `doc.go`.

## Deliverables

`timeiroh/{doc.go, timestamp.go, witness.go, cosign.go, client.go,
poh.go, locate.go, *_test.go, example_test.go, README.md, go.mod}`,
`timeiroh/cmd/time-iroh`, `./timeiroh` in the repository `go.work`
(local, gitignored) and README table. `go vet ./...` and `go test ./...`
pass from the module directory.

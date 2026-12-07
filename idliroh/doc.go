// Package idliroh demonstrates an irohidl-defined watchable key-value store
// over [github.com/tmc/go-iroh/iroh].
//
// The protocol in protocol.iroh exercises all four irohidl RPC kinds:
// unary (Put, Get), server-streaming (Watch), client-streaming (BatchPut),
// and bidirectional streaming (Sync). Generated Go bindings live in
// [github.com/tmc/go-iroh-experiments/idliroh/proto], generated Rust bindings
// live in rust/, and protocol.iroh.txt holds the executable Go/Rust
// conformance contract.
package idliroh

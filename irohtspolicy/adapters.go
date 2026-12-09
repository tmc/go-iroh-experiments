package irohtspolicy

import (
	"context"
	"errors"

	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/irpc"
)

// OpBlobsGet is the op a grant must allow for a peer to fetch blobs from
// a [BlobStore].
const OpBlobsGet = "blobs/get"

// ErrNotAllowed reports that the connection's grant does not allow the
// operation.
var ErrNotAllowed = errors.New("irohtspolicy: not allowed by the tailnet policy")

// BlobStore returns a store that opens a blob from s only for a
// connection whose grant allows [OpBlobsGet]. Serve it from a handler
// run by [Policy.Router]: the context the router gives the handler
// reaches Open through [blobs.ServeBlob]. Any other context, such as the
// application's own, is refused, so keep s for local reads.
//
// The returned store implements none of the optional store upgrades;
// [blobs.Status] falls back to Open and is refused the same way.
func BlobStore(s blobs.Store) blobs.Store { return blobStore{s} }

type blobStore struct{ s blobs.Store }

func (b blobStore) Open(ctx context.Context, hash blobs.Hash) (blobs.Blob, error) {
	if !Allowed(ctx, OpBlobsGet, "") {
		return nil, ErrNotAllowed
	}
	return b.s.Open(ctx, hash)
}

// IRPCHandle returns an [irpc.Handler] Handle function that runs h for a
// request only if the connection's grant allows the op that op names for
// it, such as "kv/put"; otherwise the caller receives [ErrNotAllowed].
// Register the handler with [Policy.Router], whose context reaches
// Handle.
func IRPCHandle[Req, Resp any](op func(Req) string, h func(context.Context, Req, *irpc.Responder[Resp]) error) func(context.Context, Req, *irpc.Responder[Resp]) error {
	return func(ctx context.Context, req Req, r *irpc.Responder[Resp]) error {
		if !Allowed(ctx, op(req), "") {
			return ErrNotAllowed
		}
		return h(ctx, req, r)
	}
}

package goproxyiroh_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"

	"github.com/tmc/go-iroh-experiments/goproxyiroh"
	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/docs"
	"golang.org/x/mod/module"
)

// Example publishes a module version into a swarm and reads it back
// through a second node that joined with the swarm ticket. Over a network
// the second node's blobs come from an iroh endpoint
// ([goproxyiroh.PeerBlobGetter]) and its index from doc sync; here both are
// taken from the first node directly.
func Example() {
	ctx := context.Background()
	first, err := goproxyiroh.NewSwarm()
	if err != nil {
		log.Fatal(err)
	}
	mv := module.Version{Path: "example.com/a", Version: "v1.0.0"}
	if _, err := first.Publish(ctx, mv, goproxyiroh.Files{
		Info: []byte(`{"Version":"v1.0.0"}`),
		Mod:  []byte("module example.com/a\n\ngo 1.26\n"),
		Zip:  []byte("a real module zip"),
	}); err != nil {
		log.Fatal(err)
	}

	// A gateway joins the swarm with the ticket, which carries the index
	// namespace and the peers to sync and fetch blobs from.
	ticket := first.Ticket(nil)
	namespace, ok := ticket.Capability().Secret()
	if !ok {
		log.Fatal("ticket carries no write capability")
	}
	store, err := blobs.NewMemStore()
	if err != nil {
		log.Fatal(err)
	}
	second, err := goproxyiroh.NewNode(store, docs.NewMemoryStore(), namespace,
		func(ctx context.Context, hash blobs.Hash) ([]byte, error) {
			return blobs.ReadBlob(ctx, first.Blobs(), hash)
		})
	if err != nil {
		log.Fatal(err)
	}
	for _, entry := range first.Doc().Entries() {
		second.Doc().Put(entry)
	}

	fmt.Println(second.Versions(mv.Path))
	gomod, err := second.File(ctx, mv, goproxyiroh.Mod)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s", gomod)
	// Output:
	// [v1.0.0]
	// module example.com/a
	//
	// go 1.26
}

func ExampleNode_ReadOnlyTicket() {
	ctx := context.Background()
	writer, err := goproxyiroh.NewSwarm()
	if err != nil {
		log.Fatal(err)
	}
	roTicket := writer.ReadOnlyTicket(nil)
	store, err := blobs.NewMemStore()
	if err != nil {
		log.Fatal(err)
	}
	mirror, err := goproxyiroh.NewReadOnlyNode(store, docs.NewMemoryStore(), roTicket.Capability().NamespaceID(), nil)
	if err != nil {
		log.Fatal(err)
	}
	_, err = mirror.Publish(ctx, module.Version{Path: "example.com/a", Version: "v1.0.0"}, goproxyiroh.Files{
		Info: []byte(`{"Version":"v1.0.0"}`),
		Mod:  []byte("module example.com/a\n"),
		Zip:  []byte("zip"),
	})
	fmt.Println(mirror.ReadOnly(), errors.Is(err, goproxyiroh.ErrReadOnly))
	// Output:
	// true true
}

func ExampleNewCache() {
	dir, err := os.MkdirTemp("", "goproxyiroh-cache-*")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(dir)

	fs, err := blobs.NewFSStore(dir)
	if err != nil {
		log.Fatal(err)
	}
	defer fs.Close()

	cache, err := goproxyiroh.NewCache(fs, 200)
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()
	for _, b := range []byte{'a', 'b', 'c'} {
		if _, err := blobs.WriteBlob(ctx, cache, bytes.Repeat([]byte{b}, 100)); err != nil {
			log.Fatal(err)
		}
	}
	fmt.Println(cache.Len(), cache.Bytes())
	// Output:
	// 2 200
}

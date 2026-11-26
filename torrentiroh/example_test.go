package torrentiroh_test

import (
	"fmt"
	"log"

	"github.com/tmc/go-iroh-experiments/torrentiroh"
	"github.com/tmc/go-iroh/blobs"
)

// Example builds a two-file torrent, formats its magnet, and inspects the
// magnet again. Nothing here touches the network: a manifest is bytes and a
// magnet is text, so a reference can be created, passed around, and examined
// before any peer is contacted.
func Example() {
	readme := []byte("torrentiroh\n")
	notes := []byte("pieces are ordinary iroh blobs\n")

	m, err := torrentiroh.NewManifest(torrentiroh.MinPieceSize, []torrentiroh.File{
		{
			Path:   "notes.txt",
			Mode:   torrentiroh.ModeRegular,
			Size:   uint64(len(notes)),
			Hash:   blobs.NewHash(notes),
			Pieces: []blobs.Hash{blobs.NewHash(notes)},
		},
		{
			Path:   "README",
			Mode:   torrentiroh.ModeRegular,
			Size:   uint64(len(readme)),
			Hash:   blobs.NewHash(readme),
			Pieces: []blobs.Hash{blobs.NewHash(readme)},
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	id, err := m.ID()
	if err != nil {
		log.Fatal(err)
	}

	magnet := torrentiroh.Magnet{Manifest: id, DisplayName: "example"}
	parsed, err := torrentiroh.ParseMagnet(magnet.String())
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println(magnet)
	fmt.Println("same torrent:", parsed.Manifest == id)
	fmt.Println("total size:", m.TotalSize)
	fmt.Println("pieces:", m.PieceCount())
	for _, f := range m.Files {
		fmt.Printf("%s %d\n", f.Path, f.Size)
	}
	// Output:
	// iroh-torrent:ojhzoomuck5mr5aaioca3kzt6f2wxnqhhufwaxpg4g5ckjyywxqq?dn=example
	// same torrent: true
	// total size: 43
	// pieces: 2
	// README 12
	// notes.txt 31
}

// ExampleParseMagnet shows that a magnet's tracker and display-name hints are
// parsed but never trusted: only the manifest hash decides what is fetched.
func ExampleParseMagnet() {
	m, err := torrentiroh.ParseMagnet("iroh-torrent:ojhzoomuck5mr5aaioca3kzt6f2wxnqhhufwaxpg4g5ckjyywxqq?dn=anything+at+all")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(m.Manifest)
	fmt.Printf("display name %q, trackers %d\n", m.DisplayName, len(m.Trackers))
	// Output:
	// 724f97399412bac8f40043840dab33f1756bb6073d0b605de6e1ba252718b5e1
	// display name "anything at all", trackers 0
}

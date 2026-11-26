# testdata

Real bytes from Sigstore's Rekor v2 log, captured 2026-09-01. They let the
default test run verify against production data with no network access.

| file | source | notes |
|---|---|---|
| `rekor-checkpoint.txt` | `https://log2025-1.rekor.sigstore.dev/checkpoint` | the signed checkpoint of tree size 91,899,905, with its log signature and three witness cosignature/v1 lines |
| `rekor-tile-0-000` | `https://log2025-1.rekor.sigstore.dev/tile/0/000` | full level-0 hash tile 0: the leaf hashes of entries 0–255 |
| `rekor-entries-000.prefix` | `https://log2025-1.rekor.sigstore.dev/tile/entries/000` | the first 3,928 bytes (8 entries) of entry bundle 0; the full bundle is ~680 KB |

`rekor-entries-000.prefix` is a prefix of an immutable full bundle, so its
entries still hash, one by one, to the first hashes of `rekor-tile-0-000`;
`TestRekorEntryBundle` checks exactly that.

Refresh with:

	curl -sO https://log2025-1.rekor.sigstore.dev/checkpoint
	curl -s -o rekor-tile-0-000 https://log2025-1.rekor.sigstore.dev/tile/0/000
	curl -s https://log2025-1.rekor.sigstore.dev/tile/entries/000 | head -c 3928 > rekor-entries-000.prefix

The tree size in `rekor-checkpoint.txt` appears in the package `Example`
output, so refreshing the checkpoint means updating that expected output.

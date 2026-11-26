package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"

	"github.com/tmc/go-iroh-experiments/agreementiroh"
)

func runSubmit(args []string) error {
	fs := newFlagSet("submit")
	addr := fs.String("node", "http://127.0.0.1:8080", "node HTTP address")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: agreement-iroh submit -node addr \"entry\"")
	}
	resp, err := http.Post(strings.TrimSuffix(*addr, "/")+"/submit", "application/octet-stream", strings.NewReader(fs.Arg(0)))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("submit: %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	_, err = os.Stdout.Write(body)
	return err
}

func runWatch(args []string) error {
	fs := newFlagSet("watch")
	addr := fs.String("node", "http://127.0.0.1:8080", "node HTTP address")
	fs.Parse(args)
	base := strings.TrimSuffix(*addr, "/")

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	var g agreementiroh.Genesis
	if err := getJSON(ctx, base+"/genesis", &g); err != nil {
		return err
	}
	var p agreementiroh.Params
	if err := getJSON(ctx, base+"/params", &p); err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/blocks", nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("watch: %s", resp.Status)
	}
	// A round that ended tentative is reported with the certificate of the
	// later final block that settled it, so blocks accumulate until one
	// arrives that its own certificate names; VerifyChain then covers the
	// whole run. The last certified block stays at the head of the next
	// run, since that is what anchors the seed the next certificate must
	// have been drawn against.
	scan := bufio.NewScanner(resp.Body)
	scan.Buffer(make([]byte, 0, 1<<20), 1<<24)
	var chain []agreementiroh.Block
	var anchored int
	for scan.Scan() {
		var view blockJSON
		if err := json.Unmarshal(scan.Bytes(), &view); err != nil {
			return err
		}
		block, cert, err := decodeBlock(view)
		if err != nil {
			return err
		}
		chain = append(chain, block)
		if cert.Block != block.Hash() {
			fmt.Printf("round %d block %s tentative, awaiting a certified descendant\n", block.Round, view.Hash[:12])
			continue
		}
		status := fmt.Sprintf("certified by %d sub-users", cert.Weight())
		if err := agreementiroh.VerifyChain(g, p, cert, chain); err != nil {
			status = "UNCERTIFIED: " + err.Error()
		}
		for i, b := range chain[anchored:] {
			tree, err := b.Tree()
			if err != nil {
				return err
			}
			label := status
			if i < len(chain[anchored:])-1 {
				label = fmt.Sprintf("finalized by round %d, %s", block.Round, status)
			}
			hash := b.Hash()
			fmt.Printf("round %d block %x tree %d %s\n", b.Round, hash[:6], tree.Tree.N, label)
		}
		chain, anchored = chain[len(chain)-1:], 1
	}
	return scan.Err()
}

func decodeBlock(view blockJSON) (agreementiroh.Block, agreementiroh.Certificate, error) {
	var block agreementiroh.Block
	var cert agreementiroh.Certificate
	blockData, err := hex.DecodeString(view.Block)
	if err != nil {
		return block, cert, err
	}
	certData, err := hex.DecodeString(view.Certificate)
	if err != nil {
		return block, cert, err
	}
	if err := block.UnmarshalBinary(blockData); err != nil {
		return block, cert, err
	}
	return block, cert, cert.UnmarshalBinary(certData)
}

func getJSON(ctx context.Context, url string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("get %s: %s", url, resp.Status)
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

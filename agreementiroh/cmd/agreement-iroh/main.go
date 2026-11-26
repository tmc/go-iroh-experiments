// Agreement-iroh runs a toy Algorand committee that finalizes a
// transparency log with no operator.
//
// Usage:
//
//	agreement-iroh key      -file node.key
//	agreement-iroh genesis  -name log -stake "id=100,id=50,..."
//	agreement-iroh node     -genesis genesis.json -key node.key [-bootstrap addr] [-listen host:port]
//	agreement-iroh submit   -node http://127.0.0.1:8080 "entry"
//	agreement-iroh watch    -node http://127.0.0.1:8080
//	agreement-iroh sim      -nodes 10 -rounds 20 [-partition 3s@r5] [-byzantine 0.3]
//
// key writes a new endpoint secret key and prints its endpoint id, which is
// the account name in a genesis stake table. genesis writes the stake table
// every node of a log must agree on. node joins the log's gossip topic,
// runs the protocol, and serves /genesis, /params, /head, /blocks and
// /submit over HTTP. submit and watch are clients of that HTTP API; watch
// verifies each block's certificate itself. sim runs the whole committee in
// one process over an in-memory bus, with optional partitions and
// adversaries, and prints per-round statistics.
package main

import (
	"flag"
	"fmt"
	"os"
)

var commands = map[string]func([]string) error{
	"key":     runKey,
	"genesis": runGenesis,
	"node":    runNode,
	"submit":  runSubmit,
	"watch":   runWatch,
	"sim":     runSim,
}

func main() {
	flag.Usage = usage
	flag.Parse()
	if flag.NArg() == 0 {
		usage()
		os.Exit(2)
	}
	cmd, ok := commands[flag.Arg(0)]
	if !ok {
		fmt.Fprintf(os.Stderr, "agreement-iroh: unknown command %q\n", flag.Arg(0))
		usage()
		os.Exit(2)
	}
	if err := cmd(flag.Args()[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "agreement-iroh: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: agreement-iroh <command> [flags]

commands:
  key      write an endpoint secret key and print its endpoint id
  genesis  write a genesis stake table
  node     run a node and serve its HTTP API
  submit   submit a log entry to a running node
  watch    stream finalized blocks from a node, verifying certificates
  sim      run a committee in one process and print per-round statistics

run "agreement-iroh <command> -h" for a command's flags
`)
}

// newFlagSet returns a flag set that reports errors under the command name.
func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet("agreement-iroh "+name, flag.ExitOnError)
	return fs
}

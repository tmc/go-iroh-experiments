package irohtailnet_test

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/tmc/go-iroh-experiments/irohtailnet"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/netaddr"
)

// Two devices on a tailnet echo over iroh, and an ordinary iroh endpoint
// cannot reach either of them. The tailnet here is an in-process test
// control server; with a real one, the tsnet.Server comes up through its
// login URL instead.
func Example() {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	tailnet, err := newTestnet()
	if err != nil {
		log.Fatal(err)
	}
	defer tailnet.Close()

	// One endpoint per tailnet device. Each lets in only the other's login.
	server, err := tailnet.node(ctx, "server")
	if err != nil {
		log.Fatal(err)
	}
	client, err := tailnet.node(ctx, "client")
	if err != nil {
		log.Fatal(err)
	}
	serverLogin, _ := login(ctx, server)
	clientLogin, _ := login(ctx, client)

	st, err := irohtailnet.Listen(server, 0)
	if err != nil {
		log.Fatal(err)
	}
	defer st.Close()
	slc, _ := server.LocalClient()
	sep, err := iroh.Bind(ctx, append(irohtailnet.Options(st,
		&irohtailnet.Admit{WhoIs: slc, Allow: irohtailnet.Allowlist{clientLogin}}),
		iroh.WithALPNs(alpn))...)
	if err != nil {
		log.Fatal(err)
	}
	defer sep.Shutdown(ctx)
	go serveEcho(ctx, sep)

	ct, err := irohtailnet.Listen(client, 0)
	if err != nil {
		log.Fatal(err)
	}
	defer ct.Close()
	clc, _ := client.LocalClient()
	cep, err := iroh.Bind(ctx, irohtailnet.Options(ct,
		&irohtailnet.Admit{WhoIs: clc, Allow: irohtailnet.Allowlist{serverLogin}})...)
	if err != nil {
		log.Fatal(err)
	}
	defer cep.Shutdown(ctx)

	addr := sep.Addr()
	tailnetOnly := len(addr.IPAddrs()) == 0 && len(addr.RelayURLs()) == 0
	for _, a := range addr.Addrs() {
		ca, ok := a.(netaddr.CustomAddr)
		ap, isOurs := irohtailnet.Decode(ca)
		tailnetOnly = tailnetOnly && ok && isOurs && irohtailnet.IsTailnetAddr(ap.Addr())
	}
	fmt.Println("server advertises only tailnet addresses:", tailnetOnly)
	fmt.Println("server has a host socket:", sep.LocalAddr().IsValid())

	reply, err := echoOnce(ctx, cep, addr, "hello over the tailnet")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("tailnet client got:", reply)

	plain, err := iroh.Bind(ctx)
	if err != nil {
		log.Fatal(err)
	}
	defer plain.Shutdown(ctx)
	dctx, dcancel := context.WithTimeout(ctx, 3*time.Second)
	defer dcancel()
	_, err = plain.Connect(dctx, addr, alpn)
	fmt.Println("plain iroh endpoint connected:", err == nil)

	// Output:
	// server advertises only tailnet addresses: true
	// server has a host socket: false
	// tailnet client got: hello over the tailnet
	// plain iroh endpoint connected: false
}

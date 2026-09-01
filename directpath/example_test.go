package directpath

import (
	"context"
	"fmt"
	"net"
)

func ExampleUDPTransport() {
	tx, err := NewUDPTransport(1, AWDL, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		panic(err)
	}
	defer tx.Close()

	fmt.Println(tx.Kind())
	// Output: awdl
}

func ExampleUDPTransports() {
	awdl, err := NewUDPTransport(1, AWDL, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		panic(err)
	}
	defer awdl.Close()
	thunderbolt, err := NewUDPTransport(2, Thunderbolt, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		panic(err)
	}
	defer thunderbolt.Close()

	transports := UDPTransports{AWDL: awdl, Thunderbolt: thunderbolt}
	if _, err := transports.Apply(&Selection{Kind: Thunderbolt}); err != nil {
		panic(err)
	}
	addrs, err := thunderbolt.LocalCustomAddrs(context.Background())
	if err != nil {
		panic(err)
	}
	fmt.Println(len(addrs))
	// Output: 1
}

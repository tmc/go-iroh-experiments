package directpath

import (
	"context"
	"fmt"
	"net"
	"time"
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

func ExampleSummarize() {
	at := time.Date(2026, 9, 18, 12, 0, 0, 0, time.UTC)
	direct := []PathSample{{ID: 0, Selected: true, RTT: time.Millisecond, HasRTT: true}}
	relay := []PathSample{{ID: 1, Selected: true, Relayed: true, RTT: 40 * time.Millisecond, HasRTT: true}}
	obs := []Observation{
		{Seq: 0, At: at, Mark: "force-relay", Paths: direct, MinRTT: time.Millisecond, LatestRTT: time.Millisecond},
		{Seq: 1, At: at.Add(30 * time.Millisecond), Paths: relay, MinRTT: time.Millisecond, LatestRTT: 40 * time.Millisecond, PTODelta: 2},
	}

	summary, err := Summarize(obs, DefaultElevationFactor)
	if err != nil {
		panic(err)
	}
	t := summary.Transitions[0]
	fmt.Println(t.From, t.To, t.Detect, t.PeakLatestRTT, t.PTOs)
	// Output: direct relay 30ms 40ms 2
}

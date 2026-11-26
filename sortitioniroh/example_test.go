package sortitioniroh_test

import (
	"crypto/sha256"
	"fmt"
	"log"
	"slices"
	"time"

	"github.com/tmc/go-iroh-experiments/sortitioniroh"
	"github.com/tmc/go-iroh/key"
)

// Example draws a committee for one epoch offline: five endpoints are enrolled
// by a roster authority, each proves its VRF output over the epoch's beacon
// context, and the finalized transcript names the committee. Over iroh the
// outputs travel on a gossip topic and every peer finalizes its own copy; the
// draw below is what each of them computes.
func Example() {
	authority := key.NewSecretKey(sha256.Sum256([]byte("example/authority")))
	var members []key.SecretKey
	var entries []sortitioniroh.RosterEntry
	for i := range 5 {
		member := key.NewSecretKey(sha256.Sum256(fmt.Appendf(nil, "example/member-%d", i)))
		members = append(members, member)
		node := sortitioniroh.NewNodeID(member.Public().EndpointID())
		entries = append(entries, sortitioniroh.NewRosterEntry(authority, node, 1))
	}
	roster, err := sortitioniroh.NewRoster(authority.Public().EndpointID(), entries)
	if err != nil {
		log.Fatal(err)
	}

	// The authority opens an epoch; its only powers are timing and eligibility.
	deadline := time.Unix(1700000000, 0)
	header := sortitioniroh.NewEpochHeader(authority, 1, roster, "example-beacon", deadline, sortitioniroh.Digest{})

	// Every member publishes a VRF output; a collector finalizes them.
	collector := sortitioniroh.NewCollector(roster, header.Context())
	for _, member := range members {
		output, err := sortitioniroh.NewMemberOutput(member, header)
		if err != nil {
			log.Fatal(err)
		}
		if err := collector.Add(output); err != nil {
			log.Fatal(err)
		}
	}
	transcript, err := collector.Finalize(members[0], header.Deadline, sortitioniroh.Digest{})
	if err != nil {
		log.Fatal(err)
	}

	// The committee is a pure function of the transcript, so anyone holding it
	// draws the same one.
	committee, err := sortitioniroh.Committee(transcript, "witness", 2, nil)
	if err != nil {
		log.Fatal(err)
	}
	again, err := sortitioniroh.Committee(transcript, "witness", 2, nil)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("candidates:", len(sortitioniroh.Candidates(transcript, nil)))
	fmt.Println("committee size:", len(committee.Selected))
	fmt.Println("recomputed identically:", slices.Equal(committee.Selected, again.Selected))
	fmt.Println("drawn from the roster:", roster.Contains(committee.Selected[0]) && roster.Contains(committee.Selected[1]))

	// Output:
	// candidates: 5
	// committee size: 2
	// recomputed identically: true
	// drawn from the roster: true
}

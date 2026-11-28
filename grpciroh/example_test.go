package grpciroh_test

import (
	"fmt"

	"github.com/tmc/go-iroh-experiments/grpciroh"
)

func Example() {
	// Server: bind an iroh.Endpoint with grpciroh.ALPN, wrap it with
	// grpciroh.Listen, and serve with grpc.Creds(grpciroh.NewCredentials()).
	// Client: dial "iroh://<endpoint-id>" with grpciroh.EndpointDialOptions(ep).
	fmt.Println(grpciroh.Scheme, grpciroh.ALPN)
	// Output: iroh grpc/iroh/1
}

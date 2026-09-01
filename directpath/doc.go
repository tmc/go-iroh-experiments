// Package directpath contains helpers for direct iroh path experiments.
//
// The command in cmd/directpath-probe prints local UDP candidates and runs a
// direct-only iroh echo between two hosts. The command in
// cmd/twobox-directpath checks direct-path upgrade with relay coordination.
// UDPTransport is a PacketTransport that binds one chosen interface address,
// and cmd/custom-link-demo uses it for an authenticated, custom-path-only
// transfer. LinkController applies renegotiated inventories to those
// transports and refreshes endpoint advertisements. RequestAndApply and
// ReplyAndApply carry that transition over an authenticated Iroh stream. It is
// appropriate for AWDL and Thunderbolt Bridge UDP experiments; it is not an
// RDMA implementation.
package directpath

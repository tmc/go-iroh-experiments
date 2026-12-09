// Package irohtspolicy uses a tailnet policy file's app capability grants
// to decide what iroh peers may do. A grant's values arrive as the CapMap
// of a WhoIs answer on the destination device; nothing is allowed by
// default.
//
// A grant names a capability, such as "example.com/cap/iroh", and gives it
// a list of values. Each value is one JSON object:
//
//	{"alpns": ["/iroh-gossip/1"], "ops": ["blobs/get"], "topics": ["irc:#ops"]}
//
// [Parse] decodes the values strictly and skips any it does not fully
// understand, so a typo or a newer field removes access instead of
// widening it. [Grant.Allows] allows a [Request] only if a single value
// allows its ALPN, its op and its topic; fields are never combined across
// values, and there are no wildcards. Tailscale resolves groups, tags and
// autogroups in a grant's src; this package never reads the policy file.
//
// # Mode A: iroh over the tailnet
//
// [Policy] is an [iroh.EndpointHooks] installed in place of
// [irohtailnet.Admit] on an endpoint built with [irohtailnet.Options].
// Each handshake is judged by one WhoIs on the connection's tailnet
// source. [Policy.Router] runs protocol handlers with the connection's
// live grant in the context, for [Allowed] and [GrantFrom], and
// [BlobStore], [IRPCHandle] and [Policy.GossipFilter] apply it to ops and
// topics. [Policy.Watch] re-checks live connections, because the tailnet
// reports no event when a grant changes; revocation takes the control
// server's push delay plus Policy.Recheck, which takes the presets
// [RecheckStrict], [RecheckDefault], [RecheckRelaxed] and
// [RecheckHandshakeOnly] or any duration. A re-check costs one local
// WhoIs per peer device with live connections and no network traffic.
//
// # Authorities
//
// The tailnet policy is one [Authority]: something that answers, for a
// connection's peer, what that peer may do toward this node. [Tailnet]
// is the tailnet's adapter, and a Policy's WhoIs and Cap describe one.
// Each authority answers with a [Verdict]: allow with a [Grant], abstain,
// deny, or, by returning an error, unavailable. A request is allowed only
// if a single value of a single authority allows it; values are never
// combined across authorities. A deny refuses the peer's key through
// every authority.
//
// # Mode B: iroh over the internet
//
// With a [Binder] set, a connection with no tailnet path is admitted for
// an endpoint that bound itself to its device over the tailnet with
// [Policy.Bind]. The tailnet still decides; only the data path leaves it.
// Until a binding expires, at most [MaxBindTTL] after it is made, whoever
// holds the endpoint's key is judged as the bound device.
//
// # Refusals
//
// Every check fails closed. A connection is refused when WhoIs fails or
// names no user or tag, when the peer is on Policy.Deny, when the device
// is shared in from another tailnet and its login is not on
// Policy.SharedIn, when Policy.Require is set and does not allow it, and,
// if accepted, when no value allows its ALPN. In mode
// B it is also refused with no live binding, or when the bound device is
// no longer at its address. A handler implementing
// [iroh.AcceptingHandler] is refused by Policy.Router, since 0-RTT could
// hand it the connection before the hooks run.
package irohtspolicy

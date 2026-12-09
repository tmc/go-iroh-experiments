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
// values, and there are no wildcards.
package irohtspolicy

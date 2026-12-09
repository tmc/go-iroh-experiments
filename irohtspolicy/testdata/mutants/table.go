package main

// mutants lists the planted faults of the spec's section 9.4, plus extras
// named after the adapter they break.
var mutants = []mutant{
	{
		Name:  "M1-ignore-capmap",
		Fault: "the evaluator allows any request that names an ALPN",
		File:  "grant.go",
		Old:   "\tfor _, v := range g.values {\n\t\tif v.allows(r) {",
		New:   "\treturn true\n\tfor _, v := range g.values {\n\t\tif v.allows(r) {",
		Pkg:   ".",
		Run:   "TestGrantAllows/^no_capability$",
	},
	{
		Name:  "M5-merge-values",
		Fault: "fields are unioned across values",
		File:  "grant.go",
		Old:   "\tfor _, v := range g.values {\n\t\tif v.allows(r) {\n\t\t\treturn true\n\t\t}\n\t}\n\treturn false",
		New:   "\tvar m value\n\tfor _, v := range g.values {\n\t\tm.ALPNs = append(m.ALPNs, v.ALPNs...)\n\t\tm.Ops = append(m.Ops, v.Ops...)\n\t\tm.Topics = append(m.Topics, v.Topics...)\n\t}\n\treturn m.allows(r)",
		Pkg:   ".",
		Run:   "TestGrantAllows/^cross-value_request_denied$",
	},
	{
		Name:  "M7-lax-decode",
		Fault: "unknown fields are accepted",
		File:  "grant.go",
		Old:   "json.RejectUnknownMembers(true)",
		New:   "json.RejectUnknownMembers(false)",
		Pkg:   ".",
		Run:   "TestGrantAllows/^unknown_field_value_skipped$",
	},
}

func init() {
	mutants = append(mutants,
		mutant{
			Name:  "M2-whois-open",
			Fault: "a failed WhoIs allows the connection",
			File:  "policy.go",
			Old:   "\tif err != nil {\n\t\treturn id, Grant{}, p.refuse(err.Error(), addr)\n\t}",
			New:   "\tif err != nil {\n\t\treturn id, Grant{values: []value{{ALPNs: []string{alpn}}}}, nil\n\t}",
			Pkg:   ".",
			Run:   "TestPolicyAdmit/^unknown_source_refused$",
		},
		mutant{
			Name:  "M3-skip-alpn",
			Fault: "the handshake ignores conn.ALPN()",
			File:  "policy.go",
			Old:   "side == iroh.SideServer && !g.Allows(Request{ALPN: alpn})",
			New:   "side == iroh.SideServer && g.IsZero()",
			Pkg:   ".",
			Run:   "TestPolicyOverTailnet/^refused_on_other_alpn$",
		},
		mutant{
			Name:  "M8-0rtt",
			Fault: "Router wraps a handler that implements iroh.AcceptingHandler",
			File:  "router.go",
			Old:   "if _, ok := h.(iroh.AcceptingHandler); ok {",
			New:   "if _, ok := h.(iroh.AcceptingHandler); ok && false {",
			Pkg:   ".",
			Run:   "TestRouterRefusesAcceptingHandler",
		},
		mutant{
			Name:  "X1-dialed-grant",
			Fault: "a dialed connection gets a grant the remote does not hold",
			File:  "policy.go",
			Old:   "\tst.set(id, g)\n\tp.track(st)",
			New:   "\tif st.side == iroh.SideClient {\n\t\tg, _ = Parse(tailcfg.PeerCapMap{p.Cap: {tailcfg.RawMessage(`{\"alpns\":[\"` + st.alpn + `\"]}`)}}, p.Cap)\n\t}\n\tst.set(id, g)\n\tp.track(st)",
			Pkg:   ".",
			Run:   "TestDialedWithoutGrant",
		},
	)
}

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

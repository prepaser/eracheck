package claims

type factMap map[string]Fact

func (facts factMap) Lookup(name string) (Fact, bool) {
	fact, ok := facts[name]
	return fact, ok
}

func literalCertificate(input int) ExprCertificate {
	return ExprCertificate{
		Nodes: []ExprNode{{}, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(input)}},
		Root:  1,
	}
}

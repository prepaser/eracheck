package claims

import "testing"

func TestDataTableOptionsNamesBindOperandSource(t *testing.T) {
	proof := func(value string) ExprCertificate {
		return ExprCertificate{Source: `"` + value + `"`, Root: 1, FunctionOwner: "MAIN", Profile: EngineEmueraEM,
			Nodes: []ExprNode{{}, literalStringNode(value)}}
	}
	certificate := CFGCertificate{Profile: EngineEmueraEM}
	table, column := proof("d"), proof("missing")
	args := []string{`"d"`, `"missing"`, "DEFAULT", "1"}
	if key, name, ok := dataTableOptionsBoundNames(certificate, "MAIN", args, table, column, false); !ok || key != "d" || name != "missing" {
		t.Fatalf("bound names = %q, %q, %t", key, name, ok)
	}
	if _, _, ok := dataTableOptionsBoundNames(certificate, "MAIN", args, table, proof("id"), false); ok {
		t.Fatal("accepted a certificate for a different column")
	}
	if _, _, ok := dataTableOptionsBoundNames(certificate, "OTHER", args, table, column, false); ok {
		t.Fatal("accepted a certificate from a different function")
	}
	integer := ExprCertificate{Source: "1", Root: 1, FunctionOwner: "MAIN", Profile: EngineEmueraEM,
		Nodes: []ExprNode{{}, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)}}}
	args[0] = "1"
	if key, _, ok := dataTableOptionsBoundNames(certificate, "MAIN", args, integer, column, false); !ok || key != "" {
		t.Fatalf("literal numeric table = %q, %t", key, ok)
	}
	integer.Nodes = []ExprNode{{}, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(2)}, {Kind: ExprBinary, Symbol: "+", Left: 1, Right: 2}}
	integer.Source, integer.Root, args[0] = "1+2", 3, "1+2"
	if _, _, ok := dataTableOptionsBoundNames(certificate, "MAIN", args, integer, column, false); ok {
		t.Fatal("accepted an unreduced numeric expression as a literal")
	}
	if key, _, ok := dataTableOptionsBoundNames(certificate, "MAIN", args, integer, column, true); !ok || key != "" {
		t.Fatalf("reduced numeric table = %q, %t", key, ok)
	}
	args[0] = `"d"`
	dynamic := ExprCertificate{Source: "USER_COL", Root: 1, FunctionOwner: "MAIN", Profile: EngineEmueraEM,
		Nodes: []ExprNode{{}, {Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "USER_COL", Value: String("missing"), Auth: "column", Present: true}},
		Facts: factMap{"USER_COL": {Value: String("missing"), Auth: "column"}}}
	args[1] = "USER_COL"
	if _, name, ok := dataTableOptionsBoundNames(certificate, "MAIN", args, table, dynamic, false); !ok || name != "missing" {
		t.Fatalf("tracked column = %q, %t", name, ok)
	}
	dynamic.Nodes[1].Value = String("id")
	if _, _, ok := dataTableOptionsBoundNames(certificate, "MAIN", args, table, dynamic, false); ok {
		t.Fatal("accepted a tracked column with a mismatched fact")
	}
}

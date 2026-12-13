package claims

import "testing"

func TestDataTableStateResultsRequireCertifiedState(t *testing.T) {
	for _, test := range []struct {
		name    string
		command string
		args    []ExprNode
		state   Value
		profile EngineProfile
		want    Value
		ok      bool
	}{
		{"absent clear", "DT_CLEAR", []ExprNode{literalStringNode("table")}, Constant(0), EngineEmueraEM, Constant(-1), true},
		{"present clear", "DT_CLEAR", []ExprNode{literalStringNode("table")}, Constant(1), EngineEmueraEM, Constant(1), true},
		{"absent string", "DT_TOXML", []ExprNode{literalStringNode("table")}, Constant(0), EngineEmueraEM, String(""), true},
		{"literal integer argument", "DT_NOCASE", []ExprNode{literalStringNode("table"), literalIntegerNode(1)}, Constant(0), EngineEmueraEM, Constant(-1), true},
		{"common profile", "DT_CLEAR", []ExprNode{literalStringNode("table")}, Constant(0), EngineCommon, Unknown(), false},
		{"unknown state", "DT_CLEAR", []ExprNode{literalStringNode("table")}, Interval(0, 1), EngineEmueraEM, Unknown(), false},
		{"dynamic argument", "DT_NOCASE", []ExprNode{literalStringNode("table"), dynamicIntegerNode("FLAG", 1)}, Constant(0), EngineEmueraEM, Unknown(), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			certificate := dataTableStateCertificate(test.command, test.args, test.state, test.profile)
			if test.name == "dynamic argument" {
				certificate.Source = `DT_NOCASE("table", FLAG)`
				certificate.Facts.(factMap)["FLAG"] = Fact{Value: Constant(1), Auth: "dynamic"}
				if !VerifySourceExpression(certificate.Source, certificate) {
					t.Fatal("dynamic DataTable source did not match its certificate")
				}
				fact := certificate
				fact.Source, fact.Root = "", 2
				if value, ok := Verify(fact); !ok || value != Constant(1) {
					t.Fatalf("dynamic DataTable fact = %#v, %v", value, ok)
				}
			}
			got, ok := Verify(certificate)
			if ok != test.ok || ok && got != test.want {
				t.Fatalf("Verify(%s) = %#v, %v; want %#v, %v", test.command, got, ok, test.want, test.ok)
			}
		})
	}
}

func TestDataTableStateResultRejectsUntrackedAbsentState(t *testing.T) {
	certificate := dataTableStateCertificate("DT_CLEAR", []ExprNode{literalStringNode("table")}, Constant(0), EngineEmueraEM)
	certificate.Nodes[2].Present = false
	certificate.Nodes[2].Value = Unknown()
	certificate.Facts = factMap{}
	if _, ok := Verify(certificate); ok {
		t.Fatal("untracked absent state was accepted")
	}
	certificate.Nodes[2].Value = Constant(0)
	if _, ok := Verify(certificate); ok {
		t.Fatal("tracked absent state was accepted")
	}
}

func TestDataTableStateResultRejectsStateAndContractMismatch(t *testing.T) {
	certificate := dataTableStateCertificate("DT_CLEAR", []ExprNode{literalStringNode("table")}, Constant(0), EngineEmueraEM)
	if value, ok := Verify(certificate); !ok || value != Constant(-1) {
		t.Fatalf("baseline = %#v, %v", value, ok)
	}
	for index, mutate := range []func(*ExprCertificate){
		func(c *ExprCertificate) { c.Nodes[2].Symbol = "$STATE:DT:other" },
		func(c *ExprCertificate) { c.Nodes[2].Provenance = SummaryProvenance },
		func(c *ExprCertificate) { c.Nodes[2].Value = Constant(1) },
		func(c *ExprCertificate) {
			c.Contracts = map[string]Contract{"DT_CLEAR": {Disposition: "modeled", ResourceFamily: "map", MinArity: 1, MaxArity: 1, StateResults: StateResults{Absent: StateResult{Kind: StateResultInteger, Integer: -1}}}}
		},
		func(c *ExprCertificate) {
			c.Contracts = map[string]Contract{"DT_CLEAR": {Disposition: "modeled", ResourceFamily: "datatable", MinArity: 1, MaxArity: 1}}
		},
	} {
		mutated := cloneDataTableCertificate(certificate)
		mutate(&mutated)
		if _, ok := Verify(mutated); ok {
			t.Fatalf("mutation %d certified state-dependent result", index)
		}
	}
}

func dataTableStateCertificate(command string, arguments []ExprNode, state Value, profile EngineProfile) ExprCertificate {
	nodes := []ExprNode{{}}
	argumentIDs := make([]uint32, len(arguments))
	for i, argument := range arguments {
		nodes = append(nodes, argument)
		argumentIDs[i] = uint32(len(nodes) - 1)
	}
	table := ""
	if len(arguments) > 0 {
		table = arguments[0].Symbol
	}
	stateID := uint32(len(nodes))
	nodes = append(nodes, ExprNode{
		Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "$STATE:DT:" + table,
		Value: state, Auth: "datatable-state", Present: true,
	})
	nodes = append(nodes, ExprNode{
		Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: command,
		First: 0, Count: uint32(len(arguments)), Left: stateID,
	})
	source := command + "(\"table\")"
	if command == "DT_NOCASE" {
		source = `DT_NOCASE("table", 1)`
	}
	return ExprCertificate{
		Nodes: nodes, Args: argumentIDs, Root: uint32(len(nodes) - 1), Source: source,
		Facts:     factMap{"$STATE:DT:" + table: {Value: state, Auth: "datatable-state"}},
		Contracts: VerifierContracts, Profile: profile,
	}
}

func cloneDataTableCertificate(certificate ExprCertificate) ExprCertificate {
	clone := certificate
	clone.Nodes = append([]ExprNode(nil), certificate.Nodes...)
	return clone
}

func literalStringNode(value string) ExprNode {
	return ExprNode{Kind: ExprString, Provenance: LiteralProvenance, Symbol: value}
}

func literalIntegerNode(value int) ExprNode {
	return ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(value)}
}

func dynamicIntegerNode(name string, value int) ExprNode {
	return ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: name, Value: Constant(value), Auth: "dynamic", Present: true}
}

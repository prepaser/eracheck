package claims

import "testing"

const testMapStateM = "$STATE:MAP:m"

func TestMapResultRequiresEmueraEMProfileAndLiteralArguments(t *testing.T) {
	facts := factMap{
		testMapStateM: {Value: Constant(1), Auth: "map-present"},
		"VALUE":       {Value: String("v"), Auth: "value"},
	}
	certificate := ExprCertificate{
		Nodes: []ExprNode{
			{},
			{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "m"},
			{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "k"},
			{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "v"},
			{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: testMapStateM, Value: Constant(1), Auth: "map-present", Present: true},
			{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "MAP_SET", First: 0, Count: 3, Left: 4},
		},
		Args: []uint32{1, 2, 3}, Root: 5, Source: `MAP_SET("m", "k", "v")`,
		Facts: facts, Contracts: VerifierContracts, Profile: EngineEmueraEM,
	}
	if value, ok := Verify(certificate); !ok || value != Constant(1) {
		t.Fatalf("EM MAP_SET = %#v, %t", value, ok)
	}

	common := certificate
	common.Profile = EngineCommon
	if value, ok := Verify(common); !ok || value != Interval(-1, 1) {
		t.Fatalf("common MAP_SET = %#v, %t", value, ok)
	}

	certificate.Nodes[3] = ExprNode{
		Kind: ExprFact, Provenance: MutableFactProvenance,
		Symbol: "VALUE", Value: String("v"), Auth: "value", Present: true,
	}
	certificate.Source = `MAP_SET("m", "k", VALUE)`
	if value, ok := Verify(certificate); !ok || value != Interval(-1, 1) {
		t.Fatalf("non-literal MAP_SET = %#v, %t", value, ok)
	}
}

func TestMapResultUsesCertifiedAbsentLifecycle(t *testing.T) {
	facts := factMap{testMapStateM: {Value: Constant(0), Auth: "map-absent"}}
	for _, test := range []struct {
		name string
		args []string
		want Value
	}{
		{"MAP_GET", []string{"m", "k"}, String("")},
		{"MAP_HAS", []string{"m", "k"}, Constant(-1)},
		{"MAP_SET", []string{"m", "k", "v"}, Constant(-1)},
		{"MAP_REMOVE", []string{"m", "k"}, Constant(-1)},
		{"MAP_SIZE", []string{"m"}, Constant(-1)},
		{"MAP_CLEAR", []string{"m"}, Constant(-1)},
	} {
		t.Run(test.name, func(t *testing.T) {
			nodes := []ExprNode{{}}
			arguments := make([]uint32, len(test.args))
			for i, argument := range test.args {
				nodes = append(nodes, ExprNode{Kind: ExprString, Provenance: LiteralProvenance, Symbol: argument})
				arguments[i] = uint32(len(nodes) - 1)
			}
			nodes = append(nodes,
				ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: testMapStateM, Value: Constant(0), Auth: "map-absent", Present: true},
				ExprNode{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: test.name, Count: uint32(len(arguments)), Left: uint32(len(nodes))},
			)
			certificate := ExprCertificate{
				Nodes: nodes, Args: arguments, Root: uint32(len(nodes) - 1), Facts: facts,
				Contracts: VerifierContracts, Profile: EngineEmueraEM,
			}
			if value, ok := Verify(certificate); !ok || value != test.want {
				t.Fatalf("value = %#v, %t; want %#v", value, ok, test.want)
			}
		})
	}
}

func TestMapExistUsesAuthenticatedResourceVariable(t *testing.T) {
	facts := factMap{
		"LOCALS":       {Value: String("m"), Auth: "name"},
		"$STATE:MAP:m": {Value: Constant(1), Auth: "map-present"},
	}
	certificate := ExprCertificate{
		Nodes: []ExprNode{
			{},
			{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "LOCALS", Value: String("m"), Auth: "name", Present: true},
			{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "$STATE:MAP:m", Value: Constant(1), Auth: "map-present", Present: true},
			{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "MAP_EXIST", First: 0, Count: 1, Left: 2},
		},
		Args: []uint32{1}, Root: 3, Facts: facts, Contracts: VerifierContracts, Profile: EngineEmueraEM,
	}
	if value, ok := Verify(certificate); !ok || value != Constant(1) {
		t.Fatalf("authenticated variable resource = %#v, %t", value, ok)
	}
}

func TestResourceExistUsesAuthenticatedNumericResourceVariable(t *testing.T) {
	facts := factMap{
		"ID":                {Value: Constant(3), Auth: "id"},
		"$STATE:GRAPHICS:3": {Value: Constant(1), Auth: "graphics-present"},
	}
	certificate := ExprCertificate{
		Nodes: []ExprNode{
			{},
			{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "ID", Value: Constant(3), Auth: "id", Present: true},
			{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "$STATE:GRAPHICS:3", Value: Constant(1), Auth: "graphics-present", Present: true},
			{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "GCREATED", First: 0, Count: 1, Left: 2},
		},
		Args: []uint32{1}, Root: 3, Facts: facts, Contracts: VerifierContracts, Profile: EngineEmueraEM,
	}
	if value, ok := Verify(certificate); !ok || value != Constant(1) {
		t.Fatalf("authenticated numeric resource = %#v, %t", value, ok)
	}
}

func TestMapExistUsesPureComputedResourceVariable(t *testing.T) {
	facts := factMap{"$STATE:MAP:m": {Value: Constant(1), Auth: "map-present"}}
	certificate := ExprCertificate{
		Nodes: []ExprNode{
			{},
			{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "m"},
			{Kind: ExprString, Provenance: LiteralProvenance, Symbol: ""},
			{Kind: ExprBinary, Symbol: "+", Left: 1, Right: 2},
			{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "$STATE:MAP:m", Value: Constant(1), Auth: "map-present", Present: true},
			{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "MAP_EXIST", First: 0, Count: 1, Left: 4},
		},
		Args: []uint32{3}, Root: 5, Facts: facts, Contracts: VerifierContracts, Profile: EngineEmueraEM,
	}
	if value, ok := Verify(certificate); !ok || value != Constant(1) {
		t.Fatalf("pure computed resource = %#v, %t", value, ok)
	}
}

func TestMapExistVariableRejectsUntrustedOrMismatchedResourceState(t *testing.T) {
	base := ExprCertificate{
		Nodes: []ExprNode{
			{},
			{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "LOCALS", Value: String("m"), Auth: "name", Present: true},
			{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "$STATE:MAP:m", Value: Constant(1), Auth: "map-present", Present: true},
			{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "MAP_EXIST", First: 0, Count: 1, Left: 2},
		},
		Args: []uint32{1}, Root: 3, Facts: factMap{
			"LOCALS":       {Value: String("m"), Auth: "name"},
			"$STATE:MAP:m": {Value: Constant(1), Auth: "map-present"},
		}, Contracts: VerifierContracts, Profile: EngineEmueraEM,
	}
	for name, mutate := range map[string]func(*ExprCertificate){
		"missing argument fact": func(c *ExprCertificate) {
			c.Facts = factMap{"$STATE:MAP:m": {Value: Constant(1), Auth: "map-present"}}
		},
		"mismatched argument value": func(c *ExprCertificate) {
			c.Facts = factMap{
				"LOCALS":       {Value: String("other"), Auth: "name"},
				"$STATE:MAP:m": {Value: Constant(1), Auth: "map-present"},
			}
		},
		"foreign state": func(c *ExprCertificate) {
			c.Nodes[2].Symbol = "$STATE:MAP:other"
			c.Facts = factMap{"LOCALS": {Value: String("m"), Auth: "name"}, "$STATE:MAP:other": {Value: Constant(1), Auth: "map-present"}}
		},
		"state auth mutation": func(c *ExprCertificate) {
			c.Nodes[2].Auth = "forged"
			c.Facts = factMap{"LOCALS": {Value: String("m"), Auth: "name"}, "$STATE:MAP:m": {Value: Constant(1), Auth: "map-present"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := base
			candidate.Nodes = append([]ExprNode(nil), base.Nodes...)
			mutate(&candidate)
			if value, ok := Verify(candidate); ok {
				t.Fatalf("untrusted variable resource accepted as %#v", value)
			}
		})
	}
}

func TestMapExistVariableWithoutStateKeepsBoundedResult(t *testing.T) {
	certificate := ExprCertificate{
		Nodes: []ExprNode{
			{},
			{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "LOCALS", Value: String("m"), Auth: "name", Present: true},
			{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "MAP_EXIST", First: 0, Count: 1},
		},
		Args: []uint32{1}, Root: 2,
		Facts: factMap{"LOCALS": {Value: String("m"), Auth: "name"}}, Contracts: VerifierContracts, Profile: EngineEmueraEM,
	}
	if value, ok := Verify(certificate); !ok || value != Interval(0, 1) {
		t.Fatalf("unknown variable resource = %#v, %t", value, ok)
	}
}

func TestMapResultRejectsStateForAnotherResource(t *testing.T) {
	certificate := ExprCertificate{
		Nodes: []ExprNode{
			{},
			{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "m"},
			{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "k"},
			{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "$STATE:MAP:other", Value: Constant(0), Auth: "map-absent", Present: true},
			{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "MAP_HAS", First: 0, Count: 2, Left: 3},
		},
		Args: []uint32{1, 2}, Root: 4,
		Facts:     factMap{"$STATE:MAP:other": {Value: Constant(0), Auth: "map-absent"}},
		Contracts: VerifierContracts, Profile: EngineEmueraEM,
	}
	baseline := certificate
	baseline.Nodes = append([]ExprNode(nil), certificate.Nodes...)
	baseline.Nodes[3].Symbol = "$STATE:MAP:m"
	baseline.Facts = factMap{"$STATE:MAP:m": {Value: Constant(0), Auth: "map-absent"}}
	if value, ok := Verify(baseline); !ok || value != Constant(-1) {
		t.Fatalf("matching resource state = %#v, %t", value, ok)
	}
	if value, ok := Verify(certificate); ok {
		t.Fatalf("foreign resource state was accepted as %#v", value)
	}
}

func TestResourceTransferRejectsStateForAnotherResource(t *testing.T) {
	for _, transfer := range []string{"resource-create", "resource-exist", "resource-release"} {
		t.Run(transfer, func(t *testing.T) {
			certificate := ExprCertificate{
				Nodes: []ExprNode{
					{},
					{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "m"},
					{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "$STATE:MAP:other", Value: Constant(0), Auth: "map-absent", Present: true},
					{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "RESOURCE", First: 0, Count: 1, Left: 2},
				},
				Args: []uint32{1}, Root: 3,
				Facts: factMap{"$STATE:MAP:other": {Value: Constant(0), Auth: "map-absent"}},
				Contracts: map[string]Contract{"RESOURCE": {
					Disposition: "modeled", Result: ResultBounded, Minimum: -1, Maximum: 1,
					MinArity: 1, MaxArity: 1, ResourceFamily: "map", Transfer: transfer,
				}}, Profile: EngineEmueraEM,
			}
			baseline := certificate
			baseline.Nodes = append([]ExprNode(nil), certificate.Nodes...)
			baseline.Nodes[2].Symbol = "$STATE:MAP:m"
			baseline.Facts = factMap{"$STATE:MAP:m": {Value: Constant(0), Auth: "map-absent"}}
			if value, ok := Verify(baseline); !ok {
				t.Fatalf("matching resource state was rejected: %#v", value)
			}
			if value, ok := Verify(certificate); ok {
				t.Fatalf("foreign resource state was accepted as %#v", value)
			}
		})
	}
}

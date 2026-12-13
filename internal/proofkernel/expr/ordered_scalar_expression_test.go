package expr

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestOrderedScalarExpression(t *testing.T) {
	names, syntaxPolicy := policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy()
	reader := shapeTestSource{lines: []source.Line{
		{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "#DIM USER_X", Active: true},
		{ID: 3, Line: 3, EndLine: 3, Text: "#DIM USER_Y", Active: true},
		{ID: 4, Line: 4, EndLine: 4, Text: "#DIM CONST USER_C=1", Active: true},
	}}
	catalog := source.Compile(reader, names)
	shapes, ok := source.CompileVariableShapes(catalog, names, syntaxPolicy, EngineEmueraEM)
	if !ok {
		t.Fatal("shape index")
	}
	xShape, ok := shapes.Lookup("MAIN", "USER_X")
	if !ok {
		t.Fatal("x shape")
	}
	yShape, ok := shapes.Lookup("MAIN", "USER_Y")
	if !ok {
		t.Fatal("y shape")
	}
	constShape, ok := shapes.Lookup("MAIN", "USER_C")
	if !ok {
		t.Fatal("const shape")
	}
	fact := func(name string, value int) ExprNode {
		return ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: name, Value: Constant(value), Auth: name, Present: true}
	}
	integer := func(value int) ExprNode {
		return ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(value)}
	}
	c := ExprCertificate{
		Facts:         factMap{"USER_X": {Value: Constant(1), Auth: "USER_X"}, "USER_Y": {Value: Constant(2), Auth: "USER_Y"}, "USER_C": {Value: Constant(1), Auth: "USER_C"}},
		FunctionOwner: "MAIN", NamePolicy: names, SyntaxPolicy: syntaxPolicy, Profile: EngineEmueraEM,
		ArrayCatalogDigest: xShape.CatalogDigest(),
		ArrayDeclarations:  sortReplayDeclarations{shapes: map[string]source.VariableShapeCapability{"USER_X": xShape, "USER_Y": yShape, "USER_C": constShape}},
		EvaluationSources:  shapeTestContext{xShape.CatalogDigest(), xShape.FunctionIdentity()},
	}
	t.Run("sequence preserves writes before failure", func(t *testing.T) {
		first := c
		first.Source = "--USER_Y"
		first.Nodes = []ExprNode{{}, fact("USER_Y", 2), {Kind: ExprUnary, Symbol: "--", Left: 1}}
		first.Root = 2
		second := c
		second.Source = "USER_Y/(--USER_X)"
		second.Nodes = []ExprNode{{}, fact("USER_Y", 2), fact("USER_X", 1), {Kind: ExprUnary, Symbol: "--", Left: 2}, {Kind: ExprBinary, Symbol: "/", Left: 1, Right: 3}}
		second.Root = 4
		outcome := ReplayOrderedNumericSequence([]ExprCertificate{first, second})
		if outcome.Completion != CompletionFailed || outcome.Failure.Kind != OrderedZeroDivisor || outcome.Failure.Operand != 1 ||
			outcome.Writes["USER_X"] != Constant(0) || outcome.Writes["USER_Y"] != Constant(1) {
			t.Fatalf("outcome = %+v", outcome)
		}
	})
	t.Run("sequence completes with an unknown final value", func(t *testing.T) {
		candidate := c
		candidate.Source = "USER_X"
		candidate.Nodes = []ExprNode{{}, {Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "USER_X", Value: Unknown(), Auth: "USER_X", Present: true}}
		candidate.Root = 1
		candidate.Facts = factMap{"USER_X": {Value: Unknown(), Auth: "USER_X"}}
		outcome := ReplayOrderedNumericSequence([]ExprCertificate{candidate})
		if outcome.Completion != CompletionNormal || outcome.Value.Known() || len(outcome.Writes) != 0 {
			t.Fatalf("outcome = %+v", outcome)
		}
	})
	t.Run("bit operands replay target updates", func(t *testing.T) {
		first := c
		first.Source, first.Nodes, first.Root = "0", []ExprNode{{}, integer(0)}, 1
		second := c
		second.Source = "USER_Y/(--USER_X)"
		second.Nodes = []ExprNode{{}, fact("USER_Y", 2), fact("USER_X", 1), {Kind: ExprUnary, Symbol: "--", Left: 2}, {Kind: ExprBinary, Symbol: "/", Left: 1, Right: 3}}
		second.Root = 4
		outcome := ReplayOrderedBitOperands([]ExprCertificate{first, second}, "USER_C", "SETBIT")
		if outcome.Completion != CompletionFailed || outcome.Failure.Kind != OrderedZeroDivisor || outcome.Failure.Operand != 1 {
			t.Fatalf("outcome = %+v", outcome)
		}
		outcome = ReplayOrderedBitOperands([]ExprCertificate{first, second}, "USER_X", "SETBIT")
		if outcome.Completion != CompletionFailed || outcome.Failure.Operand != 1 || outcome.Writes["USER_X"] != Constant(0) {
			t.Fatalf("target update not replayed: %+v", outcome)
		}
		outcome = ReplayOrderedBitOperands([]ExprCertificate{first, second}, "USER_X", "CLEARBIT")
		if outcome.Completion != CompletionFailed || outcome.Failure.Kind != OrderedBitRange || outcome.Failure.Operand != 1 || outcome.Failure.Index != -2 || outcome.Writes["USER_X"] != Constant(-1) {
			t.Fatalf("target update did not produce the bit-range failure: %+v", outcome)
		}
		first.Nodes[1].Value = Constant(64)
		first.Source = "64"
		if outcome = ReplayOrderedBitOperands([]ExprCertificate{first, second}, "USER_C", "SETBIT"); outcome.Completion != CompletionFailed || outcome.Failure.Kind != OrderedBitRange || outcome.Failure.Operand != 0 || outcome.Failure.Index != 64 {
			t.Fatalf("invalid preceding bit was not reported: %+v", outcome)
		}
	})
	for _, test := range []struct {
		name, text string
		nodes      []ExprNode
		want       int
		writes     map[string]int
		valid      bool
	}{
		{"nested increment", "(--USER_X)+0", []ExprNode{{}, fact("USER_X", 1), {Kind: ExprUnary, Symbol: "--", Left: 1}, integer(0), {Kind: ExprBinary, Symbol: "+", Left: 2, Right: 3}}, 0, map[string]int{"USER_X": 0}, true},
		{"subsequent read", "(--USER_X)+USER_X", []ExprNode{{}, fact("USER_X", 1), {Kind: ExprUnary, Symbol: "--", Left: 1}, fact("USER_X", 1), {Kind: ExprBinary, Symbol: "+", Left: 2, Right: 3}}, 0, map[string]int{"USER_X": 0}, true},
		{"post increment", "USER_X+++USER_X", []ExprNode{{}, fact("USER_X", 1), {Kind: ExprUnary, Symbol: "++post", Left: 1}, fact("USER_X", 1), {Kind: ExprBinary, Symbol: "+", Left: 2, Right: 3}}, 3, map[string]int{"USER_X": 2}, true},
		{"division right first", "USER_X/(--USER_Y)", []ExprNode{{}, fact("USER_X", 1), fact("USER_Y", 2), {Kind: ExprUnary, Symbol: "--", Left: 2}, {Kind: ExprBinary, Symbol: "/", Left: 1, Right: 3}}, 1, map[string]int{"USER_Y": 1}, true},
		{"division reads post increment first", "(--USER_X)/(USER_X++)", []ExprNode{{}, fact("USER_X", 1), {Kind: ExprUnary, Symbol: "--", Left: 1}, fact("USER_X", 1), {Kind: ExprUnary, Symbol: "++post", Left: 3}, {Kind: ExprBinary, Symbol: "/", Left: 2, Right: 4}}, 1, map[string]int{"USER_X": 1}, true},
		{"division fault", "USER_Y/(--USER_X)", []ExprNode{{}, fact("USER_Y", 2), fact("USER_X", 1), {Kind: ExprUnary, Symbol: "--", Left: 2}, {Kind: ExprBinary, Symbol: "/", Left: 1, Right: 3}}, 0, nil, false},
		{"division stops before numerator", "USER_X++/(--USER_X)", []ExprNode{{}, fact("USER_X", 1), {Kind: ExprUnary, Symbol: "++post", Left: 1}, fact("USER_X", 1), {Kind: ExprUnary, Symbol: "--", Left: 3}, {Kind: ExprBinary, Symbol: "/", Left: 2, Right: 4}}, 0, nil, false},
		{"conditional arm", "USER_X ? --USER_Y # USER_Y", []ExprNode{{}, fact("USER_X", 1), fact("USER_Y", 2), {Kind: ExprUnary, Symbol: "--", Left: 2}, fact("USER_Y", 2), {Kind: ExprConditional, Left: 1, Right: 3, Third: 4}}, 1, map[string]int{"USER_Y": 1}, true},
		{"short circuit", "USER_X || --USER_Y", []ExprNode{{}, fact("USER_X", 1), fact("USER_Y", 2), {Kind: ExprUnary, Symbol: "--", Left: 2}, {Kind: ExprBinary, Symbol: "||", Left: 1, Right: 3}}, 1, map[string]int{}, true},
		{"const mutation", "--USER_C", []ExprNode{{}, fact("USER_C", 1), {Kind: ExprUnary, Symbol: "--", Left: 1}}, 0, nil, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := c
			candidate.Source, candidate.Nodes, candidate.Root = test.text, test.nodes, uint32(len(test.nodes)-1)
			value, writes, valid, _ := ReplayOrderedNumericExpression(candidate, nil)
			if valid != test.valid || valid && value != Constant(test.want) {
				t.Fatalf("value=%v writes=%v valid=%v", value, writes, valid)
			}
			if !valid {
				if writes != nil {
					t.Fatalf("partial writes escaped: %v", writes)
				}
				return
			}
			if len(writes) != len(test.writes) {
				t.Fatalf("writes=%v", writes)
			}
			for name, expected := range test.writes {
				if writes[name] != Constant(expected) {
					t.Fatalf("writes=%v", writes)
				}
			}
		})
	}
	t.Run("zero after an increment", func(t *testing.T) {
		candidate := c
		candidate.Source = "(--USER_X)+1/USER_X"
		candidate.Nodes = []ExprNode{{}, fact("USER_X", 1), {Kind: ExprUnary, Symbol: "--", Left: 1}, integer(1), fact("USER_X", 1),
			{Kind: ExprBinary, Symbol: "/", Left: 3, Right: 4}, {Kind: ExprBinary, Symbol: "+", Left: 2, Right: 5}}
		candidate.Root = 6
		_, writes, complete, failure := ReplayOrderedNumericExpression(candidate, nil)
		if complete || failure.Kind != OrderedZeroDivisor || writes != nil {
			t.Fatalf("complete=%t failure=%+v writes=%v", complete, failure, writes)
		}
		candidate.Source = "(--USER_X)+1%USER_X"
		candidate.Nodes[5].Symbol = "%"
		_, writes, complete, failure = ReplayOrderedNumericExpression(candidate, nil)
		if complete || failure.Kind != OrderedZeroDivisor || writes != nil {
			t.Fatalf("remainder complete=%t failure=%+v writes=%v", complete, failure, writes)
		}
		candidate.Facts = factMap{"USER_X": {Value: Constant(2), Auth: "USER_X"}}
		_, writes, complete, failure = ReplayOrderedNumericExpression(candidate, nil)
		if complete || failure.Kind != OrderedNoFailure || writes != nil {
			t.Fatalf("stale fact complete=%t failure=%+v writes=%v", complete, failure, writes)
		}
	})
	t.Run("domain failure after mutation", func(t *testing.T) {
		candidate := c
		candidate.UseVerifierContracts = true
		candidate.Source = "(--USER_X)+SQRT(USER_X)"
		candidate.Facts = factMap{"USER_X": {Value: Constant(0), Auth: "USER_X"}}
		candidate.Nodes = []ExprNode{{}, fact("USER_X", 0), {Kind: ExprUnary, Symbol: "--", Left: 1}, fact("USER_X", 0),
			{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "SQRT", Count: 1}, {Kind: ExprBinary, Symbol: "+", Left: 2, Right: 4}}
		candidate.Args, candidate.Root = []uint32{3}, 5
		_, writes, complete, failure := ReplayOrderedNumericExpression(candidate, nil)
		if complete || writes != nil || failure.Kind != OrderedNumericDomain || failure.Builtin != "SQRT" || failure.Argument != 0 || failure.Node != 4 {
			t.Fatalf("complete=%t failure=%+v writes=%v", complete, failure, writes)
		}
		candidate.Source = "(--USER_X)+SQRT(USER_X+2)"
		candidate.Nodes = append(candidate.Nodes, integer(2), ExprNode{Kind: ExprBinary, Symbol: "+", Left: 3, Right: 6})
		candidate.Args[0] = 7
		value, writes, complete, failure := ReplayOrderedNumericExpression(candidate, nil)
		if !complete || value != Constant(0) || writes["USER_X"] != Constant(-1) || failure.Kind != OrderedNoFailure {
			t.Fatalf("safe argument value=%v complete=%t writes=%v failure=%+v", value, complete, writes, failure)
		}
		candidate.Source = "(--USER_X)+SQRT(USER_X)"
		candidate.Args[0] = 3
		candidate.Nodes[4].Provenance = SummaryProvenance
		_, _, _, failure = ReplayOrderedNumericExpression(candidate, nil)
		if failure.Kind != OrderedNoFailure {
			t.Fatalf("shadowed builtin returned failure %+v", failure)
		}
	})
	t.Run("domain and division follow native evaluation order", func(t *testing.T) {
		candidate := c
		candidate.UseVerifierContracts = true
		candidate.Facts = factMap{"USER_X": {Value: Constant(0), Auth: "USER_X"}, "USER_Y": {Value: Constant(0), Auth: "USER_Y"}}
		candidate.Nodes = []ExprNode{{}, fact("USER_X", 0), {Kind: ExprUnary, Symbol: "--", Left: 1},
			{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "SQRT", Count: 1}, integer(1), fact("USER_Y", 0),
			{Kind: ExprBinary, Symbol: "/", Left: 4, Right: 5}, {Kind: ExprBinary, Symbol: "+", Left: 3, Right: 6}}
		candidate.Args, candidate.Root = []uint32{2}, 7
		candidate.Source = "SQRT(--USER_X)+1/USER_Y"
		_, _, complete, failure := ReplayOrderedNumericExpression(candidate, nil)
		if complete || failure.Kind != OrderedNumericDomain || failure.Node != 3 {
			t.Fatalf("complete=%t failure=%+v", complete, failure)
		}
		candidate.Source = "SQRT(--USER_X)/USER_Y"
		candidate.Nodes[7] = ExprNode{Kind: ExprBinary, Symbol: "/", Left: 3, Right: 5}
		_, _, complete, failure = ReplayOrderedNumericExpression(candidate, nil)
		if complete || failure.Kind != OrderedZeroDivisor || failure.Node != 7 {
			t.Fatalf("complete=%t failure=%+v", complete, failure)
		}
	})
	t.Run("short circuit skips zero", func(t *testing.T) {
		candidate := c
		candidate.Source = "USER_X || 1/(--USER_X)"
		candidate.Nodes = []ExprNode{{}, fact("USER_X", 1), integer(1), fact("USER_X", 1), {Kind: ExprUnary, Symbol: "--", Left: 3},
			{Kind: ExprBinary, Symbol: "/", Left: 2, Right: 4}, {Kind: ExprBinary, Symbol: "||", Left: 1, Right: 5}}
		candidate.Root = 6
		value, writes, complete, failure := ReplayOrderedNumericExpression(candidate, nil)
		if !complete || failure.Kind != OrderedNoFailure || value != Constant(1) || len(writes) != 0 {
			t.Fatalf("value=%v complete=%t failure=%+v writes=%v", value, complete, failure, writes)
		}
	})
	t.Run("source bound subexpression after writes", func(t *testing.T) {
		candidate := c
		candidate.Source = "USER_X+USER_Y"
		candidate.Nodes = []ExprNode{{}, fact("USER_X", 1), fact("USER_Y", 2), {Kind: ExprBinary, Symbol: "+", Left: 1, Right: 2}}
		candidate.Root, candidate.SourceRoot = 1, 3
		value, _, valid, _ := ReplayOrderedNumericExpression(candidate, map[string]Value{"USER_X": Constant(3)})
		if !valid || value != Constant(3) {
			t.Fatalf("value=%v valid=%v", value, valid)
		}
		candidate.Source = "USER_X+USER_X"
		if _, _, valid, _ := ReplayOrderedNumericExpression(candidate, map[string]Value{"USER_X": Constant(3)}); valid {
			t.Fatal("accepted changed source")
		}
		candidate.Source = "USER_X+USER_Y"
		candidate.ArrayCatalogDigest = "foreign"
		if _, _, valid, _ := ReplayOrderedNumericExpression(candidate, map[string]Value{"USER_X": Constant(3)}); valid {
			t.Fatal("accepted foreign source authority")
		}
		candidate.ArrayCatalogDigest = xShape.CatalogDigest()
		candidate.Nodes = append(candidate.Nodes, integer(5))
		candidate.Root = 4
		if _, _, valid, _ := ReplayOrderedNumericExpression(candidate, nil); valid {
			t.Fatal("accepted unrelated expression node")
		}
	})
	t.Run("subexpression zero after prior writes", func(t *testing.T) {
		candidate := c
		candidate.Source = "USER_Y/(USER_X+USER_Y)"
		candidate.Nodes = []ExprNode{{}, fact("USER_Y", 2), fact("USER_X", 1), fact("USER_Y", 2),
			{Kind: ExprBinary, Symbol: "+", Left: 2, Right: 3}, {Kind: ExprBinary, Symbol: "/", Left: 1, Right: 4},
			integer(0), {Kind: ExprBinary, Symbol: "+", Left: 5, Right: 6}}
		candidate.Source += "+0"
		candidate.Root, candidate.SourceRoot = 5, 7
		_, writes, complete, failure := ReplayOrderedNumericExpression(candidate, map[string]Value{"USER_X": Constant(-2)})
		if complete || failure.Kind != OrderedZeroDivisor || writes != nil {
			t.Fatalf("complete=%t failure=%+v writes=%v", complete, failure, writes)
		}
		candidate.Root = 6
		value, _, complete, failure := ReplayOrderedNumericExpression(candidate, map[string]Value{"USER_X": Constant(-2)})
		if !complete || failure.Kind != OrderedNoFailure || value != Constant(0) {
			t.Fatalf("value=%v complete=%t failure=%+v", value, complete, failure)
		}
	})
}

type systemSlotReplayDeclarations struct {
	available bool
}

type forgedSystemSlotReplayDeclarations struct{ systemSlotReplayDeclarations }

func (forgedSystemSlotReplayDeclarations) SystemSlotProof(string) (SystemSlotProof, bool) {
	return SystemSlotProof{}, true
}

func (d systemSlotReplayDeclarations) LookupArrayDeclaration(string) (source.Declaration, bool) {
	return source.Declaration{}, false
}

func (d systemSlotReplayDeclarations) SystemSlotProof(name string) (SystemSlotProof, bool) {
	return evidence.IssueSystemSlotProof(evidence.SystemSlotProofInput{
		Name: name, Owner: "MAIN", Identity: "identity", StorageIdentity: "identity", SourceDigest: "digest", StatementDigest: evidence.DigestText("PRINTV 1/(USER_C++)"), Statement: 7,
		NameRevision: policy.DefaultNamePolicy().Revision(), SyntaxRevision: policy.DefaultSyntaxPolicy().Revision(),
		Profile: uint8(EngineEmueraEM), Authority: func() bool { return d.available },
	})
}

func TestOrderedSystemSlotNeedsAvailability(t *testing.T) {
	names, syntaxPolicy := policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy()
	for _, name := range []string{"LOCAL", "RESULT"} {
		fact := ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: name, Value: Constant(1), Auth: name, Present: true}
		certificate := ExprCertificate{
			Source: "(--" + name + ")+1/" + name, Root: 6,
			Nodes: []ExprNode{{}, fact, {Kind: ExprUnary, Symbol: "--", Left: 1},
				{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)}, fact,
				{Kind: ExprBinary, Symbol: "/", Left: 3, Right: 4}, {Kind: ExprBinary, Symbol: "+", Left: 2, Right: 5}},
			Facts: factMap{name: {Value: Constant(1), Auth: name}}, FunctionOwner: "MAIN", NamePolicy: names,
			SyntaxPolicy: syntaxPolicy, Profile: EngineEmueraEM, UseVerifierContracts: true,
			EvaluationSources: shapeTestContext{"digest", "identity"}, ArrayCatalogDigest: "digest",
		}
		for _, available := range []bool{false, true} {
			certificate.ArrayDeclarations = systemSlotReplayDeclarations{available: available}
			_, _, complete, failure := ReplayOrderedNumericExpression(certificate, nil)
			if complete || (failure.Kind == OrderedZeroDivisor) != available {
				t.Fatalf("%s available=%t complete=%t failure=%+v", name, available, complete, failure)
			}
		}
		certificate.ArrayDeclarations = forgedSystemSlotReplayDeclarations{}
		_, _, _, forged := ReplayOrderedNumericExpression(certificate, nil)
		if forged.Kind != OrderedNoFailure {
			t.Fatalf("%s accepted an unissued slot proof: %+v", name, forged)
		}
		certificate.ArrayDeclarations = systemSlotReplayDeclarations{available: true}
		certificate.ArrayCatalogDigest = "other"
		_, _, _, failure := ReplayOrderedNumericExpression(certificate, nil)
		if failure.Kind != OrderedNoFailure {
			t.Fatalf("%s accepted a different source catalog: %+v", name, failure)
		}
	}
}

func TestOrderedSystemIndexedSlot(t *testing.T) {
	names, syntaxPolicy := policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy()
	fact := ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "$ARRAY:LOCAL:0", Value: Constant(1), Auth: "slot", Present: true}
	zero := ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)}
	certificate := ExprCertificate{
		Source: "(--LOCAL:0)+1/LOCAL:0", Root: 10,
		Nodes: []ExprNode{{}, fact, zero, {Kind: ExprArray, Symbol: "LOCAL", Left: 1, First: 0, Count: 1},
			{Kind: ExprUnary, Symbol: "--", Left: 3}, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
			fact, zero, {Kind: ExprArray, Symbol: "LOCAL", Left: 6, First: 1, Count: 1},
			{Kind: ExprBinary, Symbol: "/", Left: 5, Right: 8}, {Kind: ExprBinary, Symbol: "+", Left: 4, Right: 9}},
		Args: []uint32{2, 7}, Facts: factMap{"$ARRAY:LOCAL:0": {Value: Constant(1), Auth: "slot"}},
		FunctionOwner: "MAIN", NamePolicy: names, SyntaxPolicy: syntaxPolicy, Profile: EngineEmueraEM,
		UseVerifierContracts: true, EvaluationSources: shapeTestContext{"digest", "identity"}, ArrayCatalogDigest: "digest",
	}
	for _, available := range []bool{false, true} {
		certificate.ArrayDeclarations = systemSlotReplayDeclarations{available: available}
		_, _, complete, failure := ReplayOrderedNumericExpression(certificate, nil)
		if complete || (failure.Kind == OrderedZeroDivisor) != available {
			t.Fatalf("available=%t complete=%t failure=%+v", available, complete, failure)
		}
	}
}

package claims

import (
	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestVariableSizeCatalogAvailability(t *testing.T) {
	catalog := NewVariableSizeCatalogWithAvailability(map[string][]int{"FLAG": {0}, "RESULT": {100}, "EMPTY": {}}, map[string]bool{"COUNT": true}, map[string]bool{"ARG": true})
	for _, test := range []struct {
		name string
		want bool
	}{
		{"FLAG", false},
		{"COUNT", false},
		{"ARG", false},
		{"EMPTY", false},
		{"RESULT", true},
		{"LOCAL", true},
	} {
		if got := catalog.systemAvailable(test.name, NamePolicy{}); got != test.want {
			t.Errorf("%s available = %v, want %v", test.name, got, test.want)
		}
	}
}

func TestVariableSizeCatalogDefaultResults(t *testing.T) {
	for _, test := range []struct {
		name               string
		bounds             map[string][]int
		forbidden, unknown map[string]bool
		want               int
		known              bool
	}{
		{"unavailable", nil, nil, nil, 0, false},
		{"default", map[string][]int{}, nil, nil, 100, true},
		{"override", map[string][]int{"RESULTS": {200}}, nil, nil, 200, true},
		{"unknown", map[string][]int{}, nil, map[string]bool{"RESULTS": true}, 0, false},
		{"forbidden", map[string][]int{}, map[string]bool{"RESULTS": true}, nil, 0, false},
		{"invalid extent", map[string][]int{"RESULTS": {}}, nil, nil, 0, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			catalog := NewVariableSizeCatalogWithAvailability(test.bounds, test.forbidden, test.unknown)
			if got, known := catalog.resultsArraySize(); got != test.want || known != test.known {
				t.Fatalf("RESULTS size = %d, %v; want %d, %v", got, known, test.want, test.known)
			}
		})
	}
}

func TestCharacterArrayDefaultsRespectNameTableOverrides(t *testing.T) {
	tests := []struct {
		name      string
		bounds    map[string][]int
		unknown   map[string]bool
		want      int
		available bool
	}{
		{"unknown source", nil, nil, 0, false},
		{"default", map[string][]int{}, nil, 1000, true},
		{"explicit", map[string][]int{"CFLAG": {3}}, nil, 3, true},
		{"name override", map[string][]int{"CFLAGNAME": {3}}, nil, 0, false},
		{"ambiguous name", map[string][]int{}, map[string]bool{"CFLAGNAME": true}, 0, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			catalog := NewVariableSizeCatalogWithAvailability(test.bounds, nil, test.unknown)
			dims, ok := catalog.Dimensions("CFLAG", NamePolicy{})
			if ok != test.available || ok && (len(dims) != 1 || dims[0] != test.want) {
				t.Fatalf("CFLAG dimensions = %v, %v", dims, ok)
			}
		})
	}
}

type namedSetterSources struct {
	source      string
	declaration proofsource.ArrayDeclarationWitness
}

func (s namedSetterSources) LookupEvaluationSource(id uint32) (string, bool) {
	return s.source, id == 1 && s.source != ""
}

func (s namedSetterSources) LookupArrayDeclaration(name string) (proofsource.ArrayDeclarationWitness, bool) {
	return s.declaration, key(s.declaration.Name) == key(name)
}

func namedSetterDeclaration(source, name string, size int) proofsource.ArrayDeclarationWitness {
	return proofsource.ArrayDeclarationWitness{
		Source: source, File: "MAIN.ERB", Line: 1, Name: name,
		Dimension: 1, Size: size, Digest: sourceDigest(source),
	}
}

func evaluatedArrayFixture(guard Value) (ExprCertificate, ArrayIndexWitness) {
	facts := factMap{
		"GUARD": {Value: guard, Auth: "guard"},
		"I":     {Value: Constant(3), Auth: "index"},
	}
	expression := ExprCertificate{
		Nodes: []ExprNode{
			{},
			{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "GUARD", Value: guard, Auth: "guard", Present: true},
			{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "I", Value: Constant(3), Auth: "index", Present: true},
			{Kind: ExprArray, Symbol: "A", First: 0, Count: 1},
			{Kind: ExprBinary, Symbol: "&&", Left: 1, Right: 3},
		},
		Args: []uint32{2}, Root: 4, Facts: facts,
	}
	index := ExprCertificate{
		Nodes: []ExprNode{
			{},
			{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "I", Value: Constant(3), Auth: "index", Present: true},
		},
		Root: 1, Facts: facts,
	}
	return expression, ArrayIndexWitness{Array: "A", Dimension: 0, Index: index}
}

func TestCertifiesEvaluatedArrayIndex(t *testing.T) {
	for _, test := range []struct {
		name  string
		guard Value
		want  bool
	}{
		{"true", Constant(1), true},
		{"false", Constant(0), false},
		{"unknown", Interval(0, 1), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			expression, witness := evaluatedArrayFixture(test.guard)
			if got := CertifiesEvaluatedArrayIndex(expression, witness); got != test.want {
				t.Fatalf("CertifiesEvaluatedArrayIndex() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestCertifiesEvaluatedArrayIndexWithDeclaration(t *testing.T) {
	expression, witness := evaluatedArrayFixture(Constant(1))
	declaration := namedSetterDeclaration("#DIM A,4", "A", 4)
	if !CertifiesEvaluatedArrayIndexWithDeclaration(expression, witness, declaration, false, VariableSizeCatalog{}, 0, 4) {
		t.Fatal("source declaration was not accepted")
	}
	if CertifiesEvaluatedArrayIndexWithDeclaration(expression, witness, declaration, false, VariableSizeCatalog{}, 0, 3) {
		t.Fatal("substituted limit was accepted")
	}
	declaration.Name = "B"
	if CertifiesEvaluatedArrayIndexWithDeclaration(expression, witness, declaration, false, VariableSizeCatalog{}, 0, 4) {
		t.Fatal("substituted declaration name was accepted")
	}
	catalog := NewVariableSizeCatalog(map[string][]int{"A": {4}, "CFLAG": {100}})
	dimensions, ok := catalog.Dimensions("cflag", NamePolicy{})
	if !ok || len(dimensions) != 1 {
		t.Fatal("runtime dimensions were not found")
	}
	dimensions[0] = 99
	if !CertifiesEvaluatedArrayIndexWithDeclaration(expression, witness, proofsource.ArrayDeclarationWitness{}, true, catalog, 0, 4) {
		t.Fatal("generated runtime array contract was not accepted")
	}
	if !CertifiesGeneratedArrayIndexDeclaration("CFLAG", 0, 100, NamePolicy{}, catalog) {
		t.Fatal("generated CFLAG runtime array contract was not accepted")
	}
	if CertifiesGeneratedArrayIndexDeclaration("CFLAG", 0, 99, NamePolicy{}, catalog) {
		t.Fatal("forged generated CFLAG limit was accepted")
	}
	witness.Array = "NOT_AN_ARRAY"
	if CertifiesEvaluatedArrayIndexWithDeclaration(expression, witness, proofsource.ArrayDeclarationWitness{}, true, catalog, 0, 4) {
		t.Fatal("unknown generated runtime array was accepted")
	}
}

func TestGeneratedArrayCatalogHonorsExactNames(t *testing.T) {
	catalog := NewVariableSizeCatalog(map[string][]int{"CFLAG": {100}})
	policy := NamePolicy{Variables: NameMatchExact, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	if !CertifiesGeneratedArrayIndexDeclaration("CFLAG", 0, 100, policy, catalog) {
		t.Fatal("exact loader name was rejected")
	}
	if CertifiesGeneratedArrayIndexDeclaration("cflag", 0, 100, policy, catalog) {
		t.Fatal("differently-cased exact name was authenticated")
	}
}

func TestArrayDeclarationDimensionIsBoundToExpressionAxis(t *testing.T) {
	facts := factMap{
		"I": {Value: Constant(9), Auth: "index"},
		"J": {Value: Constant(2), Auth: "index"},
	}
	expression := ExprCertificate{
		Nodes: []ExprNode{
			{},
			{Kind: ExprArray, Symbol: "A", First: 0, Count: 2},
			{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "I", Value: Constant(9), Auth: "index", Present: true},
			{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "J", Value: Constant(2), Auth: "index", Present: true},
		},
		Args: []uint32{2, 3}, Root: 1, Facts: facts,
	}
	index := ExprCertificate{Nodes: []ExprNode{
		{}, {Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "J", Value: Constant(2), Auth: "index", Present: true},
	}, Root: 1, Facts: facts}
	witness := ArrayIndexWitness{Array: "A", Dimension: 1, Index: index}
	declaration := proofsource.ArrayDeclarationWitness{
		Source: "#DIM A,4,5", File: "MAIN.ERB", Line: 1, Name: "A", Dimension: 2, Size: 4,
		Dimensions: []int{4, 5}, Digest: sourceDigest("#DIM A,4,5"),
	}
	if !CertifiesEvaluatedArrayIndexWithDeclaration(expression, witness, declaration, false, VariableSizeCatalog{}, 1, 5) {
		t.Fatal("matching declaration axis was rejected")
	}
	if CertifiesEvaluatedArrayIndexWithDeclaration(expression, witness, declaration, false, VariableSizeCatalog{}, 0, 4) {
		t.Fatal("wrong declaration axis was accepted")
	}
}

func TestEvaluatedArrayWitnessRejectsMutation(t *testing.T) {
	expression, witness := evaluatedArrayFixture(Constant(1))
	if !CertifiesEvaluatedArrayIndex(expression, witness) {
		t.Fatal("valid witness rejected")
	}
	expression.Nodes[3].Symbol = "B"
	if CertifiesEvaluatedArrayIndex(expression, witness) {
		t.Fatal("mutated array identity accepted")
	}
	expression, witness = evaluatedArrayFixture(Constant(1))
	witness.Index.Nodes[1].Symbol = "J"
	if CertifiesEvaluatedArrayIndex(expression, witness) {
		t.Fatal("mutated index accepted")
	}
	expression, witness = evaluatedArrayFixture(Constant(1))
	expression.Nodes[1].Value = Constant(0)
	if CertifiesEvaluatedArrayIndex(expression, witness) {
		t.Fatal("mutated guard evidence accepted")
	}
}

func TestCertifiesSourceCallArgument(t *testing.T) {
	facts := factMap{"S": {Value: Constant(-1), Auth: "s"}}
	argument := ExprCertificate{Nodes: []ExprNode{
		{}, {Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "S", Value: Constant(-1), Auth: "s", Present: true},
	}, Root: 1, Facts: facts}
	declaration := namedSetterDeclaration("#DIM N,4", "N", 4)
	expression := ExprCertificate{Nodes: []ExprNode{
		{},
		{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "N"},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
		{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "S", Value: Constant(-1), Auth: "s", Present: true},
		{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "VARSETEX", First: 0, Count: 4},
	}, Args: []uint32{1, 2, 3, 4}, Root: 5, Source: `VARSETEX("N", 0, 0, S)`, Facts: facts,
		EvaluationSources:    namedSetterSources{source: `VARSETEX("N", 0, 0, S)`, declaration: declaration},
		UseVerifierContracts: true, Profile: EngineEmueraEM}
	if !CertifiesSourceCallArgument(expression, "VARSETEX", 3, argument) {
		t.Fatal("source-bound call argument was rejected")
	}
	expression.Source = `VARSETEX("N", 0, 0, T)`
	if CertifiesSourceCallArgument(expression, "VARSETEX", 3, argument) {
		t.Fatal("mutated source call argument was accepted")
	}

	negative := ExprCertificate{Nodes: []ExprNode{
		{}, {Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "S", Value: Constant(-1), Auth: "s", Present: true},
		{Kind: ExprUnary, Symbol: "-", Left: 1},
	}, Root: 2, Facts: facts}
	expression.Source = `VARSETEX("N", 0, 0, -S)`
	expression.EvaluationSources = namedSetterSources{source: expression.Source, declaration: declaration}
	expression.Nodes = append(expression.Nodes, expression.Nodes[4])
	expression.Nodes[4] = ExprNode{Kind: ExprUnary, Symbol: "-", Left: uint32(len(expression.Nodes) - 1)}
	expression.Args = []uint32{1, 2, 3, 4}
	if !CertifiesSourceCallArgument(expression, "VARSETEX", 3, negative) {
		t.Fatal("source-bound unary-negative argument was rejected")
	}
}

func TestCertifiesSourceCallArgumentRejectsUnboundSetterTargets(t *testing.T) {
	argument := ExprCertificate{Nodes: []ExprNode{{}, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)}}, Root: 1}
	for _, test := range []struct {
		name, declaration string
		want              bool
	}{
		{"valid", "#DIM N,4", true},
		{"const", "#DIM CONST N,4", false},
		{"ref", "#DIM REF N,0", false},
		{"mismatch", "#DIM OTHER,4", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := `VARSETEX("N", 0, 0, 1)`
			certificate := ExprCertificate{Nodes: []ExprNode{{},
				{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "N"},
				{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
				{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
				{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
				{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "VARSETEX", First: 0, Count: 4},
			}, Args: []uint32{1, 2, 3, 4}, Root: 5, Source: source,
				EvaluationSources:    namedSetterSources{source: source, declaration: namedSetterDeclaration(test.declaration, "N", 4)},
				UseVerifierContracts: true, Profile: EngineEmueraEM}
			if got := CertifiesSourceCallArgument(certificate, "VARSETEX", 3, argument); got != test.want {
				t.Fatalf("target certification=%v, want %v", got, test.want)
			}
		})
	}
}

func FuzzEvaluatedArrayShortCircuit(f *testing.F) {
	f.Add(0)
	f.Add(1)
	f.Add(-1)
	f.Fuzz(func(t *testing.T, guard int) {
		expression, witness := evaluatedArrayFixture(Constant(guard))
		if got, want := CertifiesEvaluatedArrayIndex(expression, witness), guard != 0; got != want {
			t.Fatalf("guard %d: got %v, want %v", guard, got, want)
		}
	})
}

func TestCertifiesArrayIndexWhenContainingExpressionFails(t *testing.T) {
	facts := factMap{
		"I": {Value: Constant(3), Auth: "index"},
		"Z": {Value: Constant(0), Auth: "zero"},
	}
	nodes := []ExprNode{
		{},
		{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "I", Value: Constant(3), Auth: "index", Present: true},
		{Kind: ExprArray, Symbol: "FLAG", First: 0, Count: 1},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
		{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "Z", Value: Constant(0), Auth: "zero", Present: true},
		{Kind: ExprBinary, Symbol: "/", Left: 3, Right: 4},
		{Kind: ExprBinary, Symbol: "+", Left: 2, Right: 5},
	}
	index := ExprCertificate{Nodes: nodes, Args: []uint32{1}, Root: 1, Facts: facts}
	witness := ArrayIndexWitness{Array: "FLAG", Index: index}
	expression := ExprCertificate{Nodes: nodes, Args: []uint32{1}, Root: 6, Facts: facts, Source: "FLAG:I+1/Z", UseVerifierContracts: true}
	if !CertifiesEvaluatedArrayIndex(expression, witness) {
		t.Fatal("index before the failed later division was not certified")
	}
	expression.Source = "1/Z+FLAG:I"
	expression.Nodes = append([]ExprNode(nil), nodes...)
	expression.Nodes[6].Left, expression.Nodes[6].Right = 5, 2
	if CertifiesEvaluatedArrayIndex(expression, witness) {
		t.Fatal("index after a failed earlier division was certified")
	}
	expression.Source = "1+1/Z"
	if CertifiesEvaluatedArrayIndex(expression, witness) {
		t.Fatal("source-mismatched array was certified")
	}
	expression.Nodes = append([]ExprNode(nil), nodes...)
	expression.Nodes[5] = ExprNode{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "text"}
	expression.Nodes[6].Right = 5
	expression.Source = `FLAG:I+"text"`
	if CertifiesEvaluatedArrayIndex(expression, witness) {
		t.Fatal("index in a type-invalid expression was certified")
	}
}

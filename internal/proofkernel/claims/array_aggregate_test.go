package claims

import (
	"strconv"
	"strings"
	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func aggregateDeclaration() proofsource.ArrayDeclarationWitness {
	const source = "#DIM USER_VALUES,3"
	return proofsource.ArrayDeclarationWitness{
		Source: source, File: "MAIN.ERB", Line: 1, Name: "USER_VALUES", Dimension: 1, Size: 3,
		Dimensions: []int{3}, Digest: sourceDigest(source),
	}
}

func aggregateBoundCertificate(value int) ExprCertificate {
	return ExprCertificate{
		Nodes: []ExprNode{{}, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(value)}},
		Root:  1, Source: "" + string(rune('0'+value)),
	}
}

func aggregateElementCertificate(name string, value int) ExprCertificate {
	fact := Fact{Value: Constant(value), Auth: name}
	return ExprCertificate{
		Nodes: []ExprNode{{}, {Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: name, Value: fact.Value, Auth: fact.Auth, Present: true}},
		Root:  1, Facts: aggregateFactMap{name: fact},
	}
}

type aggregateFactMap map[string]Fact

func (m aggregateFactMap) Lookup(name string) (Fact, bool) {
	fact, ok := m[name]
	return fact, ok
}

func aggregateExpressionCertificate() ExprCertificate {
	facts := aggregateFactMap{
		"USER_VALUES":          {Value: Unknown(), Auth: "array"},
		"$ARRAY:USER_VALUES:0": {Value: Constant(1), Auth: "$ARRAY:USER_VALUES:0"},
		"$ARRAY:USER_VALUES:1": {Value: Constant(2), Auth: "$ARRAY:USER_VALUES:1"},
		"$ARRAY:USER_VALUES:2": {Value: Constant(3), Auth: "$ARRAY:USER_VALUES:2"},
	}
	return ExprCertificate{
		Nodes: []ExprNode{{},
			{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "USER_VALUES", Value: Unknown(), Auth: "array", Present: true},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(3)},
			{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "SUMARRAY", First: 0, Left: 1, Count: 3},
		},
		Args: []uint32{1, 2, 3}, Root: 4, Source: "SUMARRAY(USER_VALUES, 0, 3)", Facts: facts,
	}
}

func aggregateWitness() ArrayAggregateWitness {
	return ArrayAggregateWitness{
		Expression: aggregateExpressionCertificate(), CallNode: 4, CallName: "SUMARRAY", Array: "USER_VALUES",
		Kind: ArrayAggregateSum, Axis: ArrayAggregateLastAxis, Start: 0, End: 3,
		StartValue:  ptrAggregateCertificate(aggregateBoundCertificate(0)),
		EndValue:    ptrAggregateCertificate(aggregateBoundCertificate(3)),
		Declaration: aggregateDeclaration(),
		Elements: map[string]ExprCertificate{
			"$ARRAY:USER_VALUES:0": aggregateElementCertificate("$ARRAY:USER_VALUES:0", 1),
			"$ARRAY:USER_VALUES:1": aggregateElementCertificate("$ARRAY:USER_VALUES:1", 2),
			"$ARRAY:USER_VALUES:2": aggregateElementCertificate("$ARRAY:USER_VALUES:2", 3),
		},
		Result: Constant(6),
	}
}

func multidimensionalAggregateWitness(source, declarationSource string, dimensions, coordinates, values []int) ArrayAggregateWitness {
	args := []uint32{}
	facts := aggregateFactMap{}
	nodes := []ExprNode{{}}
	arrayID := uint32(len(nodes))
	array := ExprNode{Kind: ExprArray, Symbol: "USER_VALUES", First: 0, Count: uint32(len(coordinates))}
	nodes = append(nodes, array)
	for _, coordinate := range coordinates {
		id := uint32(len(nodes))
		nodes = append(nodes, ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(coordinate)})
		args = append(args, id)
	}
	startID := uint32(len(nodes))
	nodes = append(nodes, ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)})
	endID := uint32(len(nodes))
	nodes = append(nodes, ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(valuesCount(values))})
	callID := uint32(len(nodes))
	callArgs := []uint32{arrayID, startID, endID}
	callFirst := uint32(len(args))
	args = append(args, callArgs...)
	nodes = append(nodes, ExprNode{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "SUMARRAY", First: callFirst, Count: 3})
	for index, value := range values {
		key := aggregateIndexedFactKey("USER_VALUES", append(append([]int(nil), coordinates...), index))
		facts[key] = Fact{Value: Constant(value), Auth: key}
	}
	sourceDigestValue := sourceDigest(declarationSource)
	expression := ExprCertificate{Nodes: nodes, Args: args, Root: callID, Source: source, Facts: facts}
	selectors := make([]ExprCertificate, len(coordinates))
	for index := range coordinates {
		selectors[index] = expression
		selectors[index].Source = ""
		selectors[index].Root = args[index]
	}
	result := 0
	for _, value := range values {
		result += value
	}
	return ArrayAggregateWitness{
		Expression: expression,
		CallNode:   callID, CallName: "SUMARRAY", Array: "USER_VALUES", Kind: ArrayAggregateSum,
		Axis: ArrayAggregateLastAxis, Start: 0, End: len(values),
		StartValue: ptrAggregateCertificate(aggregateBoundCertificate(0)),
		EndValue:   ptrAggregateCertificate(aggregateBoundCertificate(len(values))),
		Selectors:  selectors,
		Declaration: proofsource.ArrayDeclarationWitness{Source: declarationSource, File: "MAIN.ERB", Line: 1,
			Name: "USER_VALUES", Dimension: len(dimensions), Size: dimensions[0], Dimensions: dimensions, Digest: sourceDigestValue},
		Elements: aggregateIndexedElementCertificates("USER_VALUES", coordinates, values, facts), Result: Constant(result),
	}
}

func valuesCount(values []int) int { return len(values) }

func aggregateIndexedFactKey(name string, coordinates []int) string {
	key := "$ARRAY:" + name
	for _, coordinate := range coordinates {
		key += ":" + strconv.Itoa(coordinate)
	}
	return key
}

func aggregateIndexedElementCertificates(name string, coordinates, values []int, facts aggregateFactMap) map[string]ExprCertificate {
	elements := make(map[string]ExprCertificate, len(values))
	for index, value := range values {
		fact := aggregateIndexedFactKey(name, append(append([]int(nil), coordinates...), index))
		elements[fact] = aggregateElementCertificate(fact, value)
	}
	return elements
}

func ptrAggregateCertificate(certificate ExprCertificate) *ExprCertificate { return &certificate }

func TestVerifyArrayAggregateRejectsUnboundState(t *testing.T) {
	witness := aggregateWitness()
	if value, ok := VerifyArrayAggregate(witness); !ok || value != Constant(6) {
		t.Fatalf("valid aggregate rejected: %#v, %v", value, ok)
	}
	witness.Elements["$ARRAY:USER_VALUES:1"] = ExprCertificate{}
	if _, ok := VerifyArrayAggregate(witness); ok {
		t.Fatal("missing element certificate accepted")
	}
}

func TestBindArrayAggregateBindsConsumingSourceAndFacts(t *testing.T) {
	witness := aggregateWitness()
	certificate := witness.Expression
	if !BindArrayAggregate(&certificate, witness) {
		t.Fatal("valid aggregate was not bound")
	}
	if value, ok := Verify(certificate); !ok || value != Constant(6) {
		t.Fatalf("bound aggregate did not replay: %#v, %v", value, ok)
	}
	facts := certificate.Facts.(aggregateFactMap)
	facts["$ARRAY:USER_VALUES:1"] = Fact{Value: Constant(9), Auth: "$ARRAY:USER_VALUES:1"}
	if _, ok := Verify(certificate); ok {
		t.Fatal("aggregate proof survived current-fact mutation")
	}
}

func TestBindArrayAggregateNormalizesAbsentFactProjection(t *testing.T) {
	witness := aggregateWitness()
	facts := witness.Expression.Facts.(aggregateFactMap)
	delete(facts, "USER_VALUES")
	witness.Expression.Nodes[1].Present = false
	certificate := witness.Expression
	if !BindArrayAggregate(&certificate, witness) {
		t.Fatal("aggregate with an absent array fact was not bound")
	}
	if value, ok := Verify(certificate); !ok || value != Constant(6) {
		t.Fatalf("absent array fact prevented replay: %#v, %v", value, ok)
	}
}

func TestBindArrayAggregateRejectsChangedContext(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*ExprCertificate)
	}{
		{"names", func(c *ExprCertificate) {
			c.NamePolicy = NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}
		}},
		{"syntax", func(c *ExprCertificate) { c.SyntaxPolicy = SyntaxPolicy{Configured: true} }},
		{"profile", func(c *ExprCertificate) { c.Profile = EngineEmueraEM }},
	} {
		t.Run(test.name, func(t *testing.T) {
			witness := aggregateWitness()
			certificate := witness.Expression
			if !BindArrayAggregate(&certificate, witness) {
				t.Fatal("valid aggregate was not bound")
			}
			if value, ok := Verify(certificate); !ok || value != Constant(6) {
				t.Fatalf("bound aggregate did not replay: %#v, %v", value, ok)
			}
			test.mutate(&certificate)
			if _, ok := Verify(certificate); ok {
				t.Fatal("aggregate proof crossed its issuing context")
			}
		})
	}
}

func TestVerifyArrayAggregateDeclarationMutationRejected(t *testing.T) {
	witness := aggregateWitness()
	witness.CallName = "MAXARRAY"
	if _, ok := VerifyArrayAggregate(witness); ok {
		t.Fatal("call-kind mutation accepted")
	}
	witness = aggregateWitness()
	witness.Declaration.Source = "#DIM B,3"
	if _, ok := VerifyArrayAggregate(witness); ok {
		t.Fatal("declaration mutation accepted")
	}
}

func TestVerifyArrayAggregateChecksDeclarationAuthority(t *testing.T) {
	witness := aggregateWitness()
	witness.Declaration.File = "GLOBAL.ERH"
	reader := declarationCatalogReader{
		paths: []string{"GLOBAL.ERH"},
		files: [][]proofsource.Line{{{ID: 7, Line: 1, Active: true, Text: witness.Declaration.Source}}},
	}
	catalog := proofsource.CompileDeclarations(reader, declarationCatalogPolicy())
	authority, ok := catalog.IssueArrayDeclaration("", witness.Declaration)
	if !ok {
		t.Fatal("array declaration authority was not issued")
	}
	witness.Declaration.SourceAuthority = &authority
	if value, ok := VerifyArrayAggregate(witness); !ok || value != witness.Result {
		t.Fatalf("authority-backed aggregate rejected: %#v, %v", value, ok)
	}
	reader.files[0][0].Text = "#DIM USER_VALUES,4"
	if _, ok := VerifyArrayAggregate(witness); ok {
		t.Fatal("aggregate retained authority after declaration mutation")
	}
}

func TestVerifyArrayAggregateChecksSymbolicDeclarationAuthority(t *testing.T) {
	const source = "#DIM USER_VALUES,LIMIT"
	const constantSource = "#DIM CONST LIMIT = 3"
	reader := declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]proofsource.Line{{
		{ID: 1, Line: 1, Active: true, Text: "@MAIN"},
		{ID: 2, Line: 2, Active: true, Text: constantSource},
		{ID: 3, Line: 3, Active: true, Text: source},
	}}}
	catalog := proofsource.CompileDeclarations(reader, declarationCatalogPolicy())
	witness := aggregateWitness()
	witness.Declaration = proofsource.ArrayDeclarationWitness{Source: source, File: "MAIN.ERB", Line: 3, Name: "USER_VALUES", Dimension: 1, Size: 3, Dimensions: []int{3}, Digest: sourceDigest(source), DimensionEvidence: []proofsource.ConstDeclarationEvidence{{Identity: "MAIN.ERB:2", Source: constantSource, SHA256: sourceDigest(constantSource), Name: "LIMIT", Value: 3}}}
	authority, ok := catalog.IssueArrayDeclaration("MAIN", witness.Declaration)
	if !ok {
		t.Fatal("symbolic authority not issued")
	}
	witness.Declaration.SourceAuthority = &authority
	if value, ok := VerifyArrayAggregate(witness); !ok || value != witness.Result {
		t.Fatalf("symbolic authority-backed aggregate rejected: %#v, %v", value, ok)
	}
	witness.Declaration.DimensionEvidence[0].Value = 4
	if _, ok := VerifyArrayAggregate(witness); ok {
		t.Fatal("mutated symbolic dimension evidence was accepted")
	}
}

func TestVerifyArrayAggregateRejectsElementMutation(t *testing.T) {
	witness := aggregateWitness()
	witness.Elements["$ARRAY:USER_VALUES:1"] = aggregateElementCertificate("$ARRAY:USER_VALUES:1", 99)
	if _, ok := VerifyArrayAggregate(witness); ok {
		t.Fatal("element mutation accepted")
	}
}

func TestVerifyArrayAggregateHonorsExactArrayNames(t *testing.T) {
	witness := aggregateWitness()
	policy := NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}
	witness.Expression.NamePolicy = policy
	witness.Expression.Source = "SUMARRAY(foo, 0, 3)"
	witness.Array = "foo"
	witness.Declaration.Name = "foo"
	witness.Declaration.Source = "#DIM foo,3"
	witness.Declaration.Digest = sourceDigest(witness.Declaration.Source)
	for index := range witness.Expression.Nodes {
		if witness.Expression.Nodes[index].Symbol == "USER_VALUES" {
			witness.Expression.Nodes[index].Symbol = "foo"
		}
	}
	facts := witness.Expression.Facts.(aggregateFactMap)
	renamedFacts := make(aggregateFactMap, len(facts))
	for name, fact := range facts {
		if name == "USER_VALUES" {
			name = "foo"
		}
		name = strings.Replace(name, "$ARRAY:USER_VALUES", "$ARRAY:foo", 1)
		fact.Auth = strings.Replace(fact.Auth, "$ARRAY:USER_VALUES", "$ARRAY:foo", 1)
		renamedFacts[name] = fact
	}
	witness.Expression.Facts = renamedFacts
	renamedElements := make(map[string]ExprCertificate, len(witness.Elements))
	for name, certificate := range witness.Elements {
		name = strings.Replace(name, "$ARRAY:USER_VALUES", "$ARRAY:foo", 1)
		if elementFacts, ok := certificate.Facts.(aggregateFactMap); ok {
			renamedElementFacts := make(aggregateFactMap, len(elementFacts))
			for factName, fact := range elementFacts {
				factName = strings.Replace(factName, "$ARRAY:USER_VALUES", "$ARRAY:foo", 1)
				fact.Auth = strings.Replace(fact.Auth, "$ARRAY:USER_VALUES", "$ARRAY:foo", 1)
				renamedElementFacts[factName] = fact
			}
			certificate.Facts = renamedElementFacts
		}
		for index := range certificate.Nodes {
			certificate.Nodes[index].Symbol = strings.Replace(certificate.Nodes[index].Symbol, "$ARRAY:USER_VALUES", "$ARRAY:foo", 1)
			certificate.Nodes[index].Auth = strings.Replace(certificate.Nodes[index].Auth, "$ARRAY:USER_VALUES", "$ARRAY:foo", 1)
		}
		renamedElements[name] = certificate
	}
	witness.Elements = renamedElements
	if value, ok := VerifyArrayAggregate(witness); !ok || value != witness.Result {
		t.Fatalf("exact-name aggregate rejected: %#v, %v", value, ok)
	}
	witness.Array = "FOO"
	if _, ok := VerifyArrayAggregate(witness); ok {
		t.Fatal("exact-name aggregate accepted a distinct array symbol")
	}
}

type selectorPolicyMutationFacts struct {
	values         map[string]Fact
	selectorLookup int
}

func (f *selectorPolicyMutationFacts) Lookup(name string) (Fact, bool) {
	if name == "x" {
		f.selectorLookup++
		if f.selectorLookup > 3 {
			return Fact{Value: Constant(9), Auth: "selector-x"}, true
		}
	}
	fact, ok := f.values[name]
	return fact, ok
}

func TestVerifyArrayAggregateUsesValidatedSelectorCoordinates(t *testing.T) {
	witness := multidimensionalAggregateWitness("SUMARRAY(USER_VALUES:x, 0, 2)", "#DIM USER_VALUES,3,2", []int{3, 2}, []int{2}, []int{4, 5})
	policy := NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}
	values := &selectorPolicyMutationFacts{values: map[string]Fact{
		"x":                      {Value: Constant(2), Auth: "selector-x"},
		"X":                      {Value: Constant(9), Auth: "selector-X"},
		"$ARRAY:USER_VALUES:2:0": {Value: Constant(4), Auth: "$ARRAY:USER_VALUES:2:0"},
		"$ARRAY:USER_VALUES:2:1": {Value: Constant(5), Auth: "$ARRAY:USER_VALUES:2:1"},
	}}
	witness.Expression.NamePolicy = policy
	witness.Expression.Facts = values
	witness.Expression.Nodes[2] = ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "x", Value: Constant(2), Auth: "selector-x", Present: true}
	witness.Expression.Source = "SUMARRAY(USER_VALUES:x, 0, 2)"
	witness.Array = "USER_VALUES"
	witness.Declaration.Source = "#DIM USER_VALUES,3,2"
	witness.Declaration.Digest = sourceDigest(witness.Declaration.Source)
	witness.Declaration.Dimensions = []int{3, 2}
	witness.Declaration.Dimension = 2
	witness.Declaration.Size = 3
	witness.Selectors[0] = witness.Expression
	witness.Selectors[0].Source = ""
	witness.Selectors[0].Root = 2
	witness.Selectors[0].NamePolicy = NamePolicy{}
	witness.Elements = map[string]ExprCertificate{
		"$ARRAY:USER_VALUES:2:0": aggregateElementCertificate("$ARRAY:USER_VALUES:2:0", 4),
		"$ARRAY:USER_VALUES:2:1": aggregateElementCertificate("$ARRAY:USER_VALUES:2:1", 5),
	}
	witness.Result = Constant(9)
	if value, ok := VerifyArrayAggregate(witness); !ok || value != witness.Result {
		t.Fatalf("validated selector aggregate rejected: %#v, %v", value, ok)
	}
}

func TestVerifyArrayAggregateRejectsRangeAndDimensionMutation(t *testing.T) {
	witness := aggregateWitness()
	witness.Start = -1
	if _, ok := VerifyArrayAggregate(witness); ok {
		t.Fatal("negative start accepted")
	}
	witness = aggregateWitness()
	witness.End = 4
	if _, ok := VerifyArrayAggregate(witness); ok {
		t.Fatal("out-of-bounds end accepted")
	}
	witness = aggregateWitness()
	witness.Declaration.Dimension = 2
	witness.Declaration.Dimensions = []int{3, 1}
	if _, ok := VerifyArrayAggregate(witness); ok {
		t.Fatal("multidimensional declaration accepted")
	}
}

func TestVerifyArrayAggregateRejectsOverflow(t *testing.T) {
	witness := aggregateWitness()
	maximum := int(^uint(0) >> 1)
	facts := witness.Expression.Facts.(aggregateFactMap)
	setFirst := func(value int) {
		facts["$ARRAY:USER_VALUES:0"] = Fact{Value: Constant(value), Auth: "$ARRAY:USER_VALUES:0"}
		witness.Elements["$ARRAY:USER_VALUES:0"] = aggregateElementCertificate("$ARRAY:USER_VALUES:0", value)
	}
	setFirst(maximum - 5)
	witness.Result = Constant(maximum)
	if value, ok := VerifyArrayAggregate(witness); !ok || value != witness.Result {
		t.Fatalf("maximum in-range sum = %#v, %v", value, ok)
	}
	setFirst(maximum - 4)
	witness.Result = Constant(0)
	if _, ok := VerifyArrayAggregate(witness); ok {
		t.Fatal("overflow accepted")
	}
}

func TestVerifyArrayAggregateAuthenticatesLastAxisRankTwoAndThree(t *testing.T) {
	for _, witness := range []ArrayAggregateWitness{
		multidimensionalAggregateWitness("SUMARRAY(USER_VALUES:1, 0, 2)", "#DIM USER_VALUES,2,2", []int{2, 2}, []int{1}, []int{4, 5}),
		multidimensionalAggregateWitness("SUMARRAY(USER_VALUES:1:0, 0, 2)", "#DIM USER_VALUES,2,1,2", []int{2, 1, 2}, []int{1, 0}, []int{7, 8}),
	} {
		if value, ok := VerifyArrayAggregate(witness); !ok || value != witness.Result {
			t.Fatalf("valid last-axis aggregate rejected: %#v, %v", value, ok)
		}
		witness.Declaration.Dimensions[0]++
		if _, ok := VerifyArrayAggregate(witness); ok {
			t.Fatal("changed declaration extent accepted")
		}
	}
}

func TestVerifyCharacterArrayAggregateAuthenticatesCharacterAxis(t *testing.T) {
	const declarationSource = "#DIM CHARADATA USER_VALUES,2"
	const source = "SUMCARRAY(USER_VALUES:0:1, 0, 3)"
	facts := aggregateFactMap{
		"CHARANUM":               {Value: Constant(3), Auth: "CHARANUM"},
		"$ARRAY:USER_VALUES:0:1": {Value: Constant(2), Auth: "$ARRAY:USER_VALUES:0:1"},
		"$ARRAY:USER_VALUES:1:1": {Value: Constant(4), Auth: "$ARRAY:USER_VALUES:1:1"},
		"$ARRAY:USER_VALUES:2:1": {Value: Constant(8), Auth: "$ARRAY:USER_VALUES:2:1"},
	}
	nodes := []ExprNode{{},
		{Kind: ExprArray, Symbol: "USER_VALUES", First: 0, Count: 2},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(3)},
		{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "SUMCARRAY", First: 2, Count: 3},
	}
	expression := ExprCertificate{Nodes: nodes, Args: []uint32{2, 3, 1, 4, 5}, Root: 6, Source: source, Facts: facts}
	characterCount := ExprCertificate{
		Nodes: []ExprNode{{}, {Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "CHARANUM", Value: Constant(3), Auth: "CHARANUM", Present: true}},
		Root:  1, Facts: facts,
	}
	witness := ArrayAggregateWitness{
		Expression: expression, CallNode: 6, CallName: "SUMCARRAY", Array: "USER_VALUES", Kind: ArrayAggregateSum,
		Axis: ArrayAggregateCharacterAxis, CharacterData: true, Start: 0, End: 3,
		StartValue: ptrAggregateCertificate(aggregateBoundCertificate(0)),
		EndValue:   ptrAggregateCertificate(aggregateBoundCertificate(3)), CharacterCount: &characterCount,
		Selectors: []ExprCertificate{aggregateBoundCertificate(0), aggregateBoundCertificate(1)},
		Declaration: proofsource.ArrayDeclarationWitness{Source: declarationSource, File: "MAIN.ERB", Line: 1, Name: "USER_VALUES", Dimension: 1, Size: 2,
			Dimensions: []int{2}, Digest: sourceDigest(declarationSource), CharacterData: true},
		Elements: map[string]ExprCertificate{
			"$ARRAY:USER_VALUES:0:1": aggregateElementCertificate("$ARRAY:USER_VALUES:0:1", 2),
			"$ARRAY:USER_VALUES:1:1": aggregateElementCertificate("$ARRAY:USER_VALUES:1:1", 4),
			"$ARRAY:USER_VALUES:2:1": aggregateElementCertificate("$ARRAY:USER_VALUES:2:1", 8),
		},
		Result: Constant(14),
	}
	if value, ok := VerifyArrayAggregate(witness); !ok || value != Constant(14) {
		t.Fatalf("valid character aggregate rejected: %#v, %v", value, ok)
	}
	witness.CharacterData = false
	if _, ok := VerifyArrayAggregate(witness); ok {
		t.Fatal("character declaration flag mutation accepted")
	}
	witness.CharacterData = true
	witness.Selectors[1] = aggregateBoundCertificate(2)
	if _, ok := VerifyArrayAggregate(witness); ok {
		t.Fatal("out-of-range fixed character-array coordinate accepted")
	}
}

func TestVerifyRankTwoCharacterAggregateMatchesRuntimeShapes(t *testing.T) {
	for _, test := range []struct {
		name string
		kind ArrayAggregateKind
	}{
		{name: "MAXCARRAY", kind: ArrayAggregateMax},
		{name: "MINCARRAY", kind: ArrayAggregateMin},
	} {
		witness := rankTwoCharacterAggregateWitness(test.name, test.kind)
		if value, ok := VerifyArrayAggregate(witness); ok {
			t.Fatalf("%s rank-two aggregate = %#v; want rejection", test.name, value)
		}
	}
	witness := rankTwoCharacterAggregateWitness("SUMCARRAY", ArrayAggregateSum)
	if value, ok := VerifyArrayAggregate(witness); ok {
		t.Fatalf("rank-two SUMCARRAY = %#v; want rejection", value)
	}
}

func rankTwoCharacterAggregateWitness(name string, kind ArrayAggregateKind) ArrayAggregateWitness {
	const declarationSource = "#DIM CHARADATA USER_VALUES,2,2"
	source := name + "(USER_VALUES:0:1:0, 0, 3)"
	facts := aggregateFactMap{"CHARANUM": {Value: Constant(3), Auth: "CHARANUM"}}
	nodes := []ExprNode{{}}
	args := []uint32{}
	arrayID := uint32(len(nodes))
	nodes = append(nodes, ExprNode{Kind: ExprArray, Symbol: "USER_VALUES", First: 0, Count: 3})
	selectors := make([]ExprCertificate, 0, 3)
	for _, coordinate := range []int{0, 1, 0} {
		id := uint32(len(nodes))
		nodes = append(nodes, ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(coordinate)})
		args = append(args, id)
		selectors = append(selectors, ExprCertificate{Root: id})
	}
	startID := uint32(len(nodes))
	nodes = append(nodes, ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)})
	endID := uint32(len(nodes))
	nodes = append(nodes, ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(3)})
	callArgs := []uint32{arrayID, startID, endID}
	callFirst := uint32(len(args))
	args = append(args, callArgs...)
	callID := uint32(len(nodes))
	nodes = append(nodes, ExprNode{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: name, First: callFirst, Count: 3})
	expression := ExprCertificate{Nodes: nodes, Args: args, Root: callID, Source: source, Facts: facts}
	for index := range selectors {
		selectors[index] = expression
		selectors[index].Source = ""
		selectors[index].Root = args[index]
	}
	values := []int{2, 4, 6}
	elements := make(map[string]ExprCertificate, len(values))
	for index, value := range values {
		fact := aggregateIndexedFactKey("USER_VALUES", []int{index, 1, 0})
		facts[fact] = Fact{Value: Constant(value), Auth: fact}
		elements[fact] = aggregateElementCertificate(fact, value)
	}
	count := ExprCertificate{
		Nodes: []ExprNode{{}, {Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "CHARANUM", Value: Constant(3), Auth: "CHARANUM", Present: true}},
		Root:  1, Facts: facts,
	}
	result := Constant(values[0])
	for _, value := range values[1:] {
		if kind == ArrayAggregateMax && value > result.Min || kind == ArrayAggregateMin && value < result.Min {
			result = Constant(value)
		}
	}
	return ArrayAggregateWitness{
		Expression: expression, CallNode: callID, CallName: name, Array: "USER_VALUES", Kind: kind, Axis: ArrayAggregateCharacterAxis,
		CharacterData: true, Start: 0, End: 3, StartValue: ptrAggregateCertificate(aggregateSubcertificate(expression, startID)),
		EndValue: ptrAggregateCertificate(aggregateSubcertificate(expression, endID)), CharacterCount: &count, Selectors: selectors,
		Declaration: proofsource.ArrayDeclarationWitness{Source: declarationSource, File: "MAIN.ERB", Line: 1, Name: "USER_VALUES", Dimension: 2,
			Size: 2, Dimensions: []int{2, 2}, Digest: sourceDigest(declarationSource), CharacterData: true},
		Elements: elements, Result: result,
	}
}

func aggregateSubcertificate(expression ExprCertificate, root uint32) ExprCertificate {
	certificate := expression
	certificate.Source = ""
	certificate.Root = root
	return certificate
}

func TestOrdinaryArrayWitnessesRejectCharacterDeclarationsAndFlagMutation(t *testing.T) {
	source := "#DIM CHARADATA USER_VALUES,2"
	witness := proofsource.ArrayDeclarationWitness{
		Source: source, File: "MAIN.ERB", Line: 1, Name: "USER_VALUES", Dimension: 1, Size: 2,
		Dimensions: []int{2}, Digest: sourceDigest(source), CharacterData: true,
	}
	if CertifiesArrayDeclaration(witness) || CertifiesSummaryArrayDeclaration(witness) {
		t.Fatal("character declaration was accepted as an ordinary array")
	}
	witness.CharacterData = false
	if CertifiesArrayDeclaration(witness) || CertifiesSummaryArrayDeclaration(witness) {
		t.Fatal("tampered character-data flag was accepted by ordinary array verifier")
	}
}

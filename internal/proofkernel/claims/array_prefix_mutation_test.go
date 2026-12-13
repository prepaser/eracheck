package claims

import (
	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

type prefixMutationDeclarations struct{}

func (prefixMutationDeclarations) LookupEvaluationSource(uint32) (string, bool) { return "", false }

func (prefixMutationDeclarations) LookupArrayDeclaration(name string) (proofsource.ArrayDeclarationWitness, bool) {
	if name != "USER_INDEX" {
		return proofsource.ArrayDeclarationWitness{}, false
	}
	return proofsource.ArrayDeclarationWitness{
		Source: "#DIM USER_INDEX,4", File: "MAIN.ERB", Line: 1, Name: "USER_INDEX", Digest: sourceDigest("#DIM USER_INDEX,4"),
		Dimension: 1, Size: 4, Dimensions: []int{4},
	}, true
}

func prefixMutationCertificate(source string, setterFirst bool) (ExprCertificate, ExprCertificate) {
	args := []uint32{1, 2, 4, 5, 3, 7}
	nodes := []ExprNode{
		{},
		{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "USER_INDEX"},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(3)},
		{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "VARSETEX", First: 0, Count: 2},
		{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "USER_INDEX", Value: Constant(0), Auth: "index", Present: true},
		{Kind: ExprArray, Symbol: "USER_ARRAY", First: 2, Count: 1},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(3)},
		{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "SUMARRAY", First: 3, Count: 3},
	}
	if !setterFirst {
		args = []uint32{1, 2, 4, 3, 6, 5}
	}
	certificate := ExprCertificate{
		Nodes: nodes, Args: args, Root: 8, Source: source,
		Facts: factMap{"USER_INDEX": {Value: Constant(0), Auth: "index"}}, EvaluationSources: prefixMutationDeclarations{},
		Contracts: map[string]Contract{
			"SUMARRAY": {Disposition: "modeled", Effect: "pure-or-read", ArgumentPolicy: "eager", MinArity: 1, MaxArity: 3},
			"VARSETEX": {Disposition: "modeled", Effect: "engine", ArgumentPolicy: "eager", MinArity: 2, MaxArity: 5},
		},
	}
	index := ExprCertificate{Nodes: []ExprNode{{}, nodes[4]}, Root: 1, Facts: factMap{"USER_INDEX": {Value: Constant(0), Auth: "index"}}}
	return certificate, index
}

func TestCertifiesArrayIndexAfterNamedSetter(t *testing.T) {
	valid, index := prefixMutationCertificate(`SUMARRAY(USER_ARRAY:USER_INDEX, VARSETEX("USER_INDEX", 3), 3)`, true)
	witness := ArrayIndexAfterNamedSetterWitness{Array: "USER_ARRAY", Dimension: 0, Index: index}
	value, ok := CertifiesArrayIndexAfterNamedSetter(valid, witness)
	if !ok || value != Constant(3) {
		t.Fatalf("post-setter value=%#v ok=%v", value, ok)
	}
	declaration := proofsource.ArrayDeclarationWitness{
		Source: "#DIM USER_ARRAY,3", File: "MAIN.ERB", Line: 1, Name: "USER_ARRAY", Digest: sourceDigest("#DIM USER_ARRAY,3"),
		Dimension: 1, Size: 3, Dimensions: []int{3},
	}
	if !CertifiesArrayIndexAfterNamedSetterWithDeclaration(valid, witness, declaration, false, VariableSizeCatalog{}, 0, 3) {
		t.Fatal("post-setter declaration binding failed")
	}
	early, index := prefixMutationCertificate(`MATCH(USER_ARRAY:USER_INDEX, 0, VARSETEX("USER_INDEX", 3), 3)`, true)
	early.Nodes[8].Symbol, early.Nodes[8].Count = "MATCH", 4
	early.Args = []uint32{1, 2, 4, 5, 6, 3, 7}
	early.Contracts["MATCH"] = Contract{Disposition: "modeled", Effect: "pure-or-read", ArgumentPolicy: "eager", MinArity: 2, MaxArity: 4}
	if value, ok := CertifiesArrayIndexAfterNamedSetter(early, ArrayIndexAfterNamedSetterWitness{Array: "USER_ARRAY", Dimension: 0, Index: index}); !ok || value != Constant(3) {
		t.Fatalf("early MATCH setter: value=%#v ok=%v", value, ok)
	}
	late, index := prefixMutationCertificate(`MATCH(USER_ARRAY:USER_INDEX, VARSETEX("USER_INDEX", 3), 0, 3)`, true)
	late.Nodes[8].Symbol, late.Nodes[8].Count = "MATCH", 4
	late.Args = []uint32{1, 2, 4, 5, 3, 6, 7}
	late.Contracts["MATCH"] = early.Contracts["MATCH"]
	if !VerifySourceExpression(late.Source, late) {
		t.Fatal("late MATCH source did not match its certificate")
	}
	if _, ok := CertifiesArrayIndexAfterNamedSetter(late, ArrayIndexAfterNamedSetterWitness{Array: "USER_ARRAY", Dimension: 0, Index: index}); ok {
		t.Fatal("setter after array read was certified")
	}
}

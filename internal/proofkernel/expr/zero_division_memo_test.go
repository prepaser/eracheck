package expr

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
)

type changingZeroDivisionFacts struct{ calls int }

func (f *changingZeroDivisionFacts) Lookup(string) (Fact, bool) {
	f.calls++
	if f.calls == 1 {
		return Fact{Value: Constant(0), Auth: "x"}, true
	}
	return Fact{Value: Constant(1), Auth: "x"}, true
}

func TestZeroDivisionMemoPreservesProofBoundaries(t *testing.T) {
	nodes := []ExprNode{{}, {Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "X", Value: Constant(0), Auth: "x", Present: true}}
	root := uint32(1)
	var source strings.Builder
	source.WriteString("X")
	for range 80 {
		nodes = append(nodes, ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "X", Value: Constant(0), Auth: "x", Present: true})
		right := uint32(len(nodes) - 1)
		nodes = append(nodes, ExprNode{Kind: ExprBinary, Symbol: "+", Left: root, Right: right})
		root = uint32(len(nodes) - 1)
		source.WriteString(" + X")
	}
	nodes = append(nodes, ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)}, ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "X", Value: Constant(0), Auth: "x", Present: true})
	numerator, denominator := uint32(len(nodes)-2), uint32(len(nodes)-1)
	nodes = append(nodes, ExprNode{Kind: ExprBinary, Symbol: "/", Left: numerator, Right: denominator})
	nodes = append(nodes, ExprNode{Kind: ExprBinary, Symbol: "+", Left: root, Right: uint32(len(nodes) - 1)})
	source.WriteString(" + 1/X")
	certificate := ExprCertificate{Nodes: nodes, Root: uint32(len(nodes) - 1), Source: source.String(), Facts: factMap{"X": {Value: Constant(0), Auth: "x"}}}
	if newZeroDivisionMemo(certificate) == nil || !HasZeroDivision(certificate) {
		t.Fatal("authenticated long expression did not prove zero division")
	}
	wrongSource := certificate
	wrongSource.Source += " + 1"
	if HasZeroDivision(wrongSource) {
		t.Fatal("cached values bypassed source authentication")
	}
	wrongFact := certificate
	wrongFact.Facts = factMap{"X": {Value: Constant(1), Auth: "x"}}
	if HasZeroDivision(wrongFact) {
		t.Fatal("cached values bypassed fact authentication")
	}
	changedFact := certificate
	changedFact.Facts = &changingZeroDivisionFacts{}
	if HasZeroDivision(changedFact) {
		t.Fatal("changed fact snapshot was accepted")
	}
	cyclic := certificate
	cyclic.Nodes = append([]ExprNode(nil), certificate.Nodes...)
	cyclic.Nodes[cyclic.Root].Left = cyclic.Root
	cyclic.Source = ""
	if newZeroDivisionMemo(cyclic) != nil || HasZeroDivision(cyclic) {
		t.Fatal("cyclic certificate was accepted")
	}
}

func TestZeroDivisionMemoHonorsShortCircuitAndOverflow(t *testing.T) {
	nodes := make([]ExprNode, 66)
	for i := 1; i < len(nodes); i++ {
		nodes[i] = ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)}
	}
	nodes = append(nodes, ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)})
	nodes = append(nodes, ExprNode{Kind: ExprBinary, Symbol: "/", Left: 66, Right: 65})
	nodes = append(nodes, ExprNode{Kind: ExprBinary, Symbol: "&&", Left: 65, Right: 67})
	short := ExprCertificate{Nodes: nodes, Root: 68, Source: "0 && 1/0"}
	if newZeroDivisionMemo(short) == nil || HasZeroDivision(short) {
		t.Fatal("short-circuited division was reported")
	}
	nodes = append(nodes, ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(minInt())})
	nodes = append(nodes, ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(-1)})
	nodes = append(nodes, ExprNode{Kind: ExprBinary, Symbol: "/", Left: 69, Right: 70})
	nodes = append(nodes, ExprNode{Kind: ExprBinary, Symbol: "+", Left: 71, Right: 67})
	overflow := ExprCertificate{Nodes: nodes, Root: 72}
	if newZeroDivisionMemo(overflow) == nil || HasZeroDivision(overflow) {
		t.Fatal("division after an overflowing prefix was reported")
	}
}

func TestSourceAuthenticationRejectsConsecutiveUnaryOperators(t *testing.T) {
	certificate := ExprCertificate{Nodes: []ExprNode{
		{},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
		{Kind: ExprUnary, Symbol: "+", Left: 1},
		{Kind: ExprUnary, Symbol: "-", Left: 2},
	}, Root: 3, Source: "-(+1)"}
	if value, ok := Verify(certificate); !ok || value != Constant(-1) {
		t.Fatalf("grouped unary expression = %v, %v", value, ok)
	}
	certificate.Source = "-+1"
	if _, ok := Verify(certificate); ok {
		t.Fatal("consecutive unary operators authenticated")
	}
}

func TestZeroDivisionInXMLOutputStyleBeforeOmittedOutput(t *testing.T) {
	certificate := ExprCertificate{
		Nodes: []ExprNode{
			{},
			{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "<r/>", Value: String("<r/>")},
			{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "/r", Value: String("/r")},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
			{Kind: ExprBinary, Symbol: "/", Left: 3, Right: 4},
			{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "XML_GET", First: 0, Count: 4},
		},
		Args: []uint32{1, 2, 0, 5}, Root: 6, Source: `XML_GET("<r/>","/r",,1/0)`, Profile: EngineEmueraEM, UseVerifierContracts: true,
	}
	if !VerifySourceExpression(certificate.Source, certificate) {
		t.Fatal("valid omitted XML output did not match the source")
	}
	if !HasZeroDivision(certificate) {
		call := certificate.Nodes[certificate.Root]
		contract, ok := zeroDivisionBuiltinContract(certificate, call)
		t.Logf("contract=%+v ok=%v call=%v evaluated=%v", contract, ok, validZeroDivisionCallNodeAt(certificate, certificate.Root, call), evaluatedCallArguments(certificate, call, certificate.Args))
		t.Fatal("style division before omitted output was not detected")
	}
	if !HasLiteralZeroDivision(certificate) {
		t.Fatal("style division was not detected during argument restructuring")
	}
	for _, source := range []string{`XML_GET("<r/>","/r",1,1/0)`, `XML_SET("<r/>","/r",,1/0)`} {
		if VerifySourceExpression(source, certificate) {
			t.Fatalf("mismatched omitted argument accepted: %s", source)
		}
	}
	legacy := certificate
	legacy.Profile = EngineEmuera1824
	if VerifySourceExpression(legacy.Source, legacy) || HasZeroDivision(legacy) {
		t.Fatal("unavailable legacy XML method was accepted")
	}
}

func TestZeroDivisionRejectsAuthenticatedConstIncrement(t *testing.T) {
	for _, test := range []struct {
		declaration         string
		authenticated, want bool
	}{
		{"#DIM CONST USER_C = 0", true, false},
		{"#DIM USER_C = 0", true, true},
		{"#DIM CONST USER_C = 0", false, true},
	} {
		declaration := source.Declaration{Kind: source.DeclarationArray, File: "MAIN.ERB", Line: 1, Name: "USER_C", Source: test.declaration, Dimensions: []int{1}}
		declaration.Digest = evidence.DigestText(declaration.Source)
		proof, ok := evidence.IssueArrayDeclarationProof(evidence.ArrayDeclarationProofInput{Source: declaration.Source, SourceSHA256: declaration.Digest, File: declaration.File, Name: declaration.Name, Line: declaration.Line, Dimension: 1, Size: 1, Dimensions: declaration.Dimensions, PolicyRevision: policy.DefaultNamePolicy().Revision(), CatalogDigest: "test", Authority: func() bool { return true }, Consumer: func(string) bool { return true }})
		if !ok {
			t.Fatal("declaration evidence not issued")
		}
		if !test.authenticated {
			proof = evidence.ArrayDeclarationProof{}
		}
		certificate := ExprCertificate{Nodes: []ExprNode{{},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
			{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "USER_C", Value: Constant(0), Auth: "c", Present: true},
			{Kind: ExprUnary, Symbol: "++post", Left: 2},
			{Kind: ExprBinary, Symbol: "/", Left: 1, Right: 3},
		}, Root: 4, Source: "1/(USER_C++)", ArrayCatalogDigest: "test", Facts: factMap{"USER_C": {Value: Constant(0), Auth: "c"}}, ArrayDeclarations: metadataDeclarationProofs{matrixDeclarationProofs{declaration: declaration, proof: proof}}}
		if got := HasZeroDivision(certificate); got != test.want {
			t.Errorf("%s authenticated=%v: got %v, want %v", test.declaration, test.authenticated, got, test.want)
		}
	}
}

func TestMetadataTypeInferenceRejectsInvalidMethodConstruction(t *testing.T) {
	for _, test := range []struct {
		name, source string
		key          ExprNode
		want         bool
	}{
		{"valid GETNUM", `GETNUM(ITEMPRICE,"key")+1/0`, ExprNode{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "key", Value: String("key")}, true},
		{"invalid GETNUM", `GETNUM(ITEMPRICE,1)+1/0`, ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)}, false},
		{"unknown key type", `GETNUM(ITEMPRICE,USER_UNKNOWN)+1/0`, ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "USER_UNKNOWN", Value: Unknown(), Auth: "key", Present: true}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			certificate := ExprCertificate{
				Nodes: []ExprNode{
					{},
					{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "ITEMPRICE", Value: Unknown(), Auth: "item", Present: true},
					test.key,
					{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "GETNUM", First: 0, Count: 2},
					{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
					{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
					{Kind: ExprBinary, Symbol: "/", Left: 4, Right: 5},
					{Kind: ExprBinary, Symbol: "+", Left: 3, Right: 6},
				},
				Args: []uint32{1, 2}, Root: 7, Source: test.source, Profile: EngineEmueraEM, UseVerifierContracts: true,
				Facts: factMap{"ITEMPRICE": {Value: Unknown(), Auth: "item"}, "USER_UNKNOWN": {Value: Unknown(), Auth: "key"}},
			}
			if got := HasLiteralZeroDivision(certificate); got != test.want {
				t.Fatalf("load-time zero division = %v, want %v", got, test.want)
			}
		})
	}
}

type shapeTestSource struct{ lines []source.Line }

func (r shapeTestSource) FileCount() int                   { return 1 }
func (r shapeTestSource) FileIdentity(int) string          { return "main.erb" }
func (r shapeTestSource) FileLineCount(int) int            { return len(r.lines) }
func (r shapeTestSource) FileLine(_, line int) source.Line { return r.lines[line] }

type shapeTestReader struct {
	capability source.VariableShapeCapability
	found      bool
}

func (r shapeTestReader) LookupArrayDeclaration(string) (source.Declaration, bool) {
	return source.Declaration{}, false
}
func (r shapeTestReader) LookupVariableShape(string) (source.VariableShapeCapability, uint32, bool) {
	return r.capability, 7, r.found
}

type shapeTestContext struct{ digest, function string }

func (c shapeTestContext) LookupEvaluationSource(uint32) (string, bool) {
	return "PRINTV 1/(USER_C++)", true
}
func (c shapeTestContext) LookupEvaluationContext(uint32) (string, string, bool) {
	return c.digest, c.function, true
}

func TestZeroDivisionMutationShapeBindsSourceContext(t *testing.T) {
	names, syntaxPolicy := policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy()
	makeCapability := func(declaration string) source.VariableShapeCapability {
		reader := shapeTestSource{lines: []source.Line{
			{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
			{ID: 2, Line: 2, EndLine: 2, Text: declaration, Active: true},
		}}
		catalog := source.Compile(reader, names)
		index, ok := source.CompileVariableShapes(catalog, names, syntaxPolicy, EngineEmueraEM)
		if !ok {
			t.Fatal("could not compile variable shapes")
		}
		capability, ok := index.Lookup("MAIN", "USER_C")
		if !ok {
			t.Fatal("could not issue variable shape")
		}
		return capability
	}
	mutable := makeCapability("#DIM USER_C = 0")
	constant := makeCapability("#DIM CONST USER_C = ABS(0)")
	certificate := ExprCertificate{Nodes: []ExprNode{{},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
		{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "USER_C", Value: Constant(0), Auth: "c", Present: true},
		{Kind: ExprUnary, Symbol: "++post", Left: 2},
		{Kind: ExprBinary, Symbol: "/", Left: 1, Right: 3},
	}, Root: 4, Source: "1/(USER_C++)", Facts: factMap{"USER_C": {Value: Constant(0), Auth: "c"}}, FunctionOwner: "MAIN", NamePolicy: names, SyntaxPolicy: syntaxPolicy, Profile: EngineEmueraEM}
	for _, test := range []struct {
		name       string
		capability source.VariableShapeCapability
		context    shapeTestContext
		found      bool
		want       bool
	}{
		{"mutable", mutable, shapeTestContext{mutable.CatalogDigest(), mutable.FunctionIdentity()}, true, true},
		{"constant", constant, shapeTestContext{constant.CatalogDigest(), constant.FunctionIdentity()}, true, false},
		{"foreign catalog", mutable, shapeTestContext{constant.CatalogDigest(), constant.FunctionIdentity()}, true, false},
		{"foreign function", mutable, shapeTestContext{mutable.CatalogDigest(), "other:1:@MAIN"}, true, false},
		{"missing capability", source.VariableShapeCapability{}, shapeTestContext{mutable.CatalogDigest(), mutable.FunctionIdentity()}, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			current := certificate
			current.ArrayDeclarations = shapeTestReader{test.capability, test.found}
			current.EvaluationSources = test.context
			if got := HasZeroDivision(current); got != test.want {
				t.Fatalf("zero-division proof = %v, want %v", got, test.want)
			}
		})
	}
}

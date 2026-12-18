package lineage

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestRuntimeFactLineagePreservationUsesNamePolicy(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}
	for _, test := range []struct {
		source string
		want   bool
	}{
		{"IF abs()", false},
		{"IF abs(1)", false},
		{"IF ABS(1)", true},
		{"IF absurd()", false},
	} {
		t.Run(test.source, func(t *testing.T) {
			assignment := runtimeFactAssignment(0, runtimeFactValueZero, Constant(0), Unknown())
			assignment.Witness.NamePolicy = policy
			witness := RuntimeFactLineageWitness{
				CFG: CFGCertificate{NamePolicy: policy, Nodes: []Node{
					{Source: runtimeFactValueZero}, {Source: test.source}, {Source: "ENDIF"}, {Source: "PRINTL abs"},
				}},
				Node: 3, Fact: "VALUE", Value: Constant(0),
				Transitions: []RuntimeFactTransition{assignment, runtimeFactPreserve(1), runtimeFactPreserve(2)},
			}
			if got := VerifyRuntimeFactLineage(witness); got != test.want {
				t.Fatalf("preservation = %t, want %t: %+v", got, test.want, DiagnoseRuntimeFactLineage(witness))
			}
		})
	}
}

func TestRuntimeStatementPreservationRejectsForeignNamePolicy(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}
	token := preservationTokens(t)["safe"]
	witness := RuntimeStatementPreservationWitness{
		Source: "IF safe(1)", Fact: "VALUE", NamePolicy: policy,
		Calls: []RuntimeExpressionCallPreservationWitness{{Target: "SAFE", Token: token, Revision: token.SourceRevision()}},
	}
	if VerifyRuntimeStatementPreservation(witness).Certified {
		t.Fatal("legacy function token authenticated an Exact call with a different name")
	}
}

func TestEvaluatedSourcePreservationUsesNamePolicy(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}
	for _, test := range []struct {
		source string
		want   bool
	}{
		{`IF STRFORM("{abs(1)}") == ""`, false},
		{`PRINTFORM {abs(1)}`, false},
		{`IF @"{abs(1)}" == ""`, false},
		{`IF STRFORM("{ABS(1)}") == ""`, true},
		{`PRINTFORM {ABS(1)}`, true},
		{`IF @"{ABS(1)}" == ""`, true},
	} {
		witness := RuntimeStatementPreservationWitness{Source: test.source, Fact: "VALUE", NamePolicy: policy}
		if got := VerifyRuntimeStatementPreservation(witness).Certified; got != test.want {
			t.Errorf("%s: certified=%t, want %t", test.source, got, test.want)
		}
	}
}

func TestEvaluatedSourcePreservationRejectsShadowedBuiltin(t *testing.T) {
	catalog := proofsource.CompileDeclarations(declarationCatalogReader{
		paths: []string{"MAIN.ERB"}, files: [][]proofsource.Line{{
			{ID: 1, Text: "@MAIN", Active: true},
			{ID: 2, Text: "@ABS(ARG)", Active: true},
			{ID: 3, Text: "#FUNCTION", Active: true},
		}},
	})
	authority, ok := catalog.IssueFunctionShadowAuthority()
	if !ok {
		t.Fatal("missing function shadow authority")
	}
	t.Cleanup(catalog.Release)
	for _, source := range []string{`IF STRFORM("{ABS(1)}") == ""`, `PRINTFORM {ABS(1)}`} {
		witness := RuntimeStatementPreservationWitness{
			Source: source, Fact: "VALUE", FunctionShadowAuthority: &authority,
		}
		if got := VerifyRuntimeStatementPreservation(witness); got.Certified {
			t.Fatalf("shadowed builtin was certified for %s: %+v", source, got)
		}
	}
	if got := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{
		Source: `IF STRFORM("{ABS(1)}") == ""`, Fact: "VALUE",
	}).Certified; !got {
		t.Fatal("unshadowed builtin lost preservation")
	}
	catalog.Release()
	if authority.ValidFor(defaultNamePolicy()) {
		t.Fatal("released source catalog retained function shadow authority")
	}
}

func TestRuntimeFactLineageBindsOuterShadowContext(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}
	catalog := proofsource.CompileDeclarations(declarationCatalogReader{
		paths: []string{"MAIN.ERB", "GLOBALS.ERH"}, files: [][]proofsource.Line{
			{
				{ID: 1, Text: "@MAIN", Active: true},
				{ID: 2, Text: "USER_VALUE = 0", Active: true},
				{ID: 8, Text: "PRINTL after", Active: true},
				{ID: 3, Text: "@ABS", Active: true},
				{ID: 4, Text: "#FUNCTION", Active: true},
				{ID: 5, Text: "USER_VALUE = 1", Active: true},
				{ID: 6, Text: "RETURNF 0", Active: true},
			},
			{{ID: 7, Text: "#DIM GLOBAL USER_VALUE", Active: true}},
		},
	}, policy)
	t.Cleanup(catalog.Release)
	authority := engine.NewCFGAuthority(graph.NewContext(catalog), nil, EngineCommon)
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("missing MAIN")
	}
	assignment := RuntimeFactTransition{Node: 0, Witness: RuntimeFactWitness{
		Kind: RuntimeFactDirectAssignment, Source: "USER_VALUE = 0", Fact: "USER_VALUE", Target: "USER_VALUE", Value: Constant(0),
		Declarations: []MutationDeclaration{{Name: "USER_VALUE", Source: "#DIM GLOBAL USER_VALUE"}}, NamePolicy: policy,
	}}
	for _, test := range []struct {
		name  string
		nodes []Node
		last  int
		want  bool
	}{
		{name: "mutating shadow", nodes: []Node{{Source: "USER_VALUE = 0"}, {Source: "IF ABS()"}, {Source: "PRINTL inside"}, {Source: "ENDIF"}, {Source: "PRINTL after"}}, last: 4, want: false},
		{name: "pure output", nodes: []Node{{Source: "USER_VALUE = 0"}, {Source: "PRINTL after"}}, last: 1, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			transitions := []RuntimeFactTransition{assignment}
			for node := 1; node <= test.last; node++ {
				transitions = append(transitions, RuntimeFactTransition{Node: node, PreserveStatement: &RuntimeStatementPreservationWitness{Source: test.nodes[node].Source, Fact: "USER_VALUE"}})
			}
			witness := RuntimeFactLineageWitness{
				CFG: CFGCertificate{NamePolicy: policy, Authority: authority, FunctionIdentity: function.CFG.FunctionIdentity, Nodes: test.nodes}, Node: test.last,
				Fact: "USER_VALUE", Value: Constant(0), Transitions: transitions,
			}
			if got := VerifyRuntimeFactLineage(witness); got != test.want {
				t.Fatalf("lineage = %t, want %t: %+v", got, test.want, DiagnoseRuntimeFactLineage(witness))
			}
		})
	}
}

func TestRuntimeFactSyntaxPolicyRejectsStandaloneAndLineage(t *testing.T) {
	syntax := SyntaxPolicy{AllowFullWidthSpace: false, CommandCaseSensitive: true, Configured: true}
	cases := []struct {
		name, source, fact string
		value              Value
		standalone         RuntimeFactWitness
	}{
		{
			name: "lowercase reset", source: "delallchara", fact: "CHARANUM", value: Constant(0),
			standalone: RuntimeFactWitness{Kind: RuntimeFactCharacterReset, Source: "delallchara", Fact: "CHARANUM", Value: Constant(0), SyntaxPolicy: syntax},
		},
		{
			name: "full width assignment", source: "VALUE\u3000=\u30001", fact: "VALUE", value: Constant(1),
			standalone: RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: "VALUE\u3000=\u30001", Fact: "VALUE", Target: "VALUE", Value: Constant(1), SyntaxPolicy: syntax, Declarations: []MutationDeclaration{{Name: "VALUE", Source: "#DIM VALUE"}}},
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if VerifyRuntimeFact(test.standalone) {
				t.Fatal("standalone syntax violation was accepted")
			}
			witness := RuntimeFactLineageWitness{
				CFG:  CFGCertificate{SyntaxPolicy: syntax, Nodes: []Node{{Source: test.source}, {Source: "PRINTL after"}}},
				Node: 1, Fact: test.fact, Value: test.value,
				Transitions: []RuntimeFactTransition{
					{Node: 0, Witness: func() RuntimeFactWitness {
						copy := test.standalone
						copy.SyntaxPolicy = SyntaxPolicy{}
						return copy
					}()},
					{Node: 1, Preserve: true},
				},
			}
			if VerifyRuntimeFactLineage(witness) {
				t.Fatal("outer syntax violation was accepted")
			}
		})
	}
}

func TestRuntimeFactSyntaxPolicyAllowsVariableCaseAndQuotedFullWidth(t *testing.T) {
	syntax := SyntaxPolicy{AllowFullWidthSpace: false, CommandCaseSensitive: true, Configured: true}
	for _, witness := range []RuntimeFactWitness{
		{Kind: RuntimeFactDirectAssignment, Source: "v = 1", Fact: "v", Target: "v", Value: Constant(1), SyntaxPolicy: syntax, Declarations: []MutationDeclaration{{Name: "v", Source: "#DIM v"}}},
		{Kind: RuntimeFactDirectAssignment, Source: "VALUE '= \"a\u3000b\"", Fact: "VALUE", Target: "VALUE", Value: String("a\u3000b"), SyntaxPolicy: syntax, Declarations: []MutationDeclaration{{Name: "VALUE", Source: "#DIMS VALUE"}}},
	} {
		if !VerifyRuntimeFact(witness) {
			t.Fatalf("valid syntax was rejected: %#v", witness)
		}
	}
}

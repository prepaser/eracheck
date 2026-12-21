package claims

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/lineage"
)

func compileWitnesses(cfg CFGCertificate) *UnreachableWitnessCompiler {
	return CompileUnreachableWitnesses(cfg, lineage.GraphicsExits{})
}

const (
	witnessDead    = "PRINTL dead"
	witnessLive    = "PRINTL live"
	witnessTryGoto = "TRYCGOTO DEST"
	witnessSelect  = "SELECTCASE VALUE"
	witnessEmpty   = "CASE 3 TO 1"
)

func TestUnreachableWitnessCauseKinds(t *testing.T) {
	tests := []struct {
		name        string
		certificate CFGCertificate
		nodes       []int
		want        []UnreachableCause
	}{
		{
			name: "explicit transfer",
			certificate: CFGCertificate{Nodes: []Node{
				{Source: "RETURN"},
				{Source: witnessDead},
			}},
			nodes: []int{1},
			want:  []UnreachableCause{{Kind: UnreachableCauseExplicitTransfer, Source: 0}},
		},
		{
			name: "explicit goto",
			certificate: CFGCertificate{Nodes: []Node{
				{Source: "GOTO LIVE"},
				{Source: witnessDead},
				{Source: "$LIVE"},
			}},
			nodes: []int{1},
			want:  []UnreachableCause{{Kind: UnreachableCauseExplicitTransfer, Source: 0}},
		},
		{
			name: "constant branch",
			certificate: CFGCertificate{Nodes: []Node{
				{Source: "IF 0", Condition: literalCertificate(0)},
				{Source: witnessDead},
				{Source: "ENDIF"},
			}},
			nodes: []int{1},
			want:  []UnreachableCause{{Kind: UnreachableCauseBranch, Source: 0}},
		},
		{
			name: "single-line branch",
			certificate: CFGCertificate{Nodes: []Node{
				{Source: "SIF 0", Condition: literalCertificate(0)},
				{Source: witnessDead},
				{Source: witnessLive},
			}},
			nodes: []int{1},
			want:  []UnreachableCause{{Kind: UnreachableCauseBranch, Source: 0}},
		},
		{
			name: "authenticated nonreturn",
			certificate: CFGCertificate{
				Nodes: []Node{
					{Source: "CALL STOP", Target: "FORGED"},
					{Source: witnessDead},
				},
				NonReturningTargets: map[string]bool{"STOP": true},
			},
			nodes: []int{1},
			want:  []UnreachableCause{{Kind: UnreachableCauseNonReturning, Source: 0}},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			witness, ok := compileWitnesses(test.certificate).Witness(test.nodes)
			if !ok {
				t.Fatal("unreachable region was rejected")
			}
			assertUnreachableCauses(t, witness.Causes, test.want)
		})
	}
}

func TestUnreachableWitnessCharacterizesKnownTryFallbacks(t *testing.T) {
	tests := []struct {
		name        string
		certificate CFGCertificate
		fallback    int
	}{
		{
			name: "call",
			certificate: CFGCertificate{
				Nodes: []Node{
					{Source: "TRYCCALL KNOWN"},
					{Source: "PRINTL success"},
					{Source: "CATCH"},
					{Source: witnessDead},
					{Source: "ENDCATCH"},
					{Source: witnessLive},
				},
				Available: map[string]bool{"KNOWN": true},
			},
			fallback: 3,
		},
		{
			name: "goto",
			certificate: CFGCertificate{Nodes: []Node{
				{Source: witnessTryGoto},
				{Source: "CATCH"},
				{Source: witnessDead},
				{Source: "ENDCATCH"},
				{Source: "RETURN"},
				{Source: "$DEST"},
				{Source: "RETURN"},
			}},
			fallback: 2,
		},
		{
			name: "form call",
			certificate: CFGCertificate{
				Nodes: []Node{
					{
						Source: "TRYCCALLFORM {TARGET}", Target: "KNOWN", DynamicTarget: true,
					},
					{Source: "CATCH"},
					{Source: witnessDead},
					{Source: "ENDCATCH"},
				},
				Available: map[string]bool{"KNOWN": true},
			},
			fallback: 2,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.name == "form call" {
				test.certificate.Nodes[0].FormTarget = issueConstantFormProofInCFG(t, test.certificate, 0, "KNOWN", []FormFact{{
					Name: "TARGET", Value: String("KNOWN"), Auth: formTargetAuth, Present: true,
				}}, []MutationDeclaration{{Name: "TARGET", Source: `#DIMS CONST TARGET = "KNOWN"`}}).Binding()
				if test.certificate.Nodes[0].FormTarget == nil {
					t.Fatal("source-authorized FORM proof was not issued")
				}
			}
			witness, ok := compileWitnesses(test.certificate).Witness([]int{test.fallback})
			if !ok {
				t.Fatal("known TRY fallback was not certified unreachable")
			}
			if !witness.OptionalFallbackComplete {
				t.Fatal("known TRY fallback was not completely restored")
			}
			assertUnreachableCauses(t, witness.Causes, []UnreachableCause{
				{Kind: UnreachableCauseOptionalFallback, Source: 0},
			})
		})
	}
}

func TestUnreachableWitnessDoesNotInventTryFallbacks(t *testing.T) {
	nodes := []Node{
		{Source: "TRYCCALL MAYBE"},
		{Source: "PRINTL success"},
		{Source: "CATCH"},
		{Source: witnessLive},
		{Source: "ENDCATCH"},
	}
	for _, certificate := range []CFGCertificate{
		{Nodes: nodes},
		{Nodes: nodes, Available: map[string]bool{}, ClosedProfile: true},
	} {
		if _, ok := compileWitnesses(certificate).Witness([]int{3}); ok {
			t.Fatalf("reachable or missing-target fallback was certified: %#v", certificate)
		}
	}
	mutated := CFGCertificate{
		Nodes: []Node{
			{
				Source: "TRYCCALLFORM {TARGET}", Target: "FORGED", DynamicTarget: true,
				FormTarget: NewFormTargetProof(`{TARGET}`, "KNOWN", []FormFact{{
					Name: "TARGET", Value: String("KNOWN"), Auth: formTargetAuth, Present: true,
				}}).Binding(),
			},
			{Source: "CATCH"},
			{Source: witnessLive},
			{Source: "ENDCATCH"},
		},
		Available: map[string]bool{"FORGED": true},
	}
	if _, ok := compileWitnesses(mutated).Witness([]int{2}); ok {
		t.Fatal("mutated FORM target forged an optional fallback witness")
	}
}

func TestUnreachableWitnessRejectsPartialFallbackCoverage(t *testing.T) {
	certificate := CFGCertificate{Nodes: []Node{
		{Source: witnessTryGoto},
		{Source: "CATCH"},
		{Source: "RETURN"},
		{Source: "ENDCATCH"},
		{Source: witnessDead},
		{Source: "RETURN"},
		{Source: "$DEST"},
		{Source: "RETURN"},
	}}
	witness, ok := compileWitnesses(certificate).Witness([]int{2, 4, 5})
	if !ok {
		t.Fatal("mixed unreachable region was not certified")
	}
	if witness.OptionalFallbackComplete {
		t.Fatalf("partial fallback coverage was accepted: %#v", witness)
	}
}

func TestUnreachableWitnessCertifiesEmptyCaseRange(t *testing.T) {
	certificate := CFGCertificate{Nodes: []Node{
		{Source: witnessSelect},
		{Source: witnessEmpty},
		{Source: witnessDead},
		{Source: "CASEELSE"},
		{Source: witnessLive},
		{Source: "ENDSELECT"},
	}}
	witness, ok := compileWitnesses(certificate).Witness([]int{2})
	if !ok {
		t.Fatal("empty CASE body was not certified unreachable")
	}
	assertUnreachableCauses(t, witness.Causes, []UnreachableCause{{
		Kind: UnreachableCauseEmptyCase, Source: 0,
	}})
	if !witness.EmptyCaseComplete {
		t.Fatal("empty CASE body was not completely restored")
	}
}

func TestUnreachableWitnessKeepsEmptyCaseCoverageConservative(t *testing.T) {
	mixed := CFGCertificate{Nodes: []Node{
		{Source: witnessSelect},
		{Source: "CASE 3 TO 1, 7"},
		{Source: witnessLive},
		{Source: "ENDSELECT"},
	}}
	if _, ok := compileWitnesses(mixed).Witness([]int{2}); ok {
		t.Fatal("mixed valid CASE body was certified unreachable")
	}
	for _, test := range []struct {
		source string
		want   bool
	}{
		{"CASE 3 TO 1, 7 TO 4", true},
		{"CASE HIGH TO LOW", false},
		{"CASE 1 TO 3", false},
	} {
		certificate := CFGCertificate{Nodes: []Node{{Source: witnessSelect}, {Source: test.source}, {Source: witnessDead}, {Source: "ENDSELECT"}}}
		_, got := compileWitnesses(certificate).Witness([]int{2})
		if got != test.want {
			t.Errorf("%s: certified=%v, want %v", test.source, got, test.want)
		}
	}
	partial := CFGCertificate{Nodes: []Node{
		{Source: witnessSelect},
		{Source: witnessEmpty},
		{Source: "RETURN"},
		{Source: witnessDead},
		{Source: "CASEELSE"},
		{Source: witnessLive},
		{Source: "ENDSELECT"},
	}}
	witness, ok := compileWitnesses(partial).Witness([]int{2, 3})
	if !ok {
		t.Fatal("partial empty CASE region was not certified unreachable")
	}
	if witness.EmptyCaseComplete {
		t.Fatalf("partial empty CASE coverage was accepted: %#v", witness)
	}
}

func TestUnreachableWitnessReturnsEveryReachableFrontier(t *testing.T) {
	certificate := CFGCertificate{Nodes: []Node{
		{Source: "IF FLAG"},
		{Source: "RETURN"},
		{Source: "ELSE"},
		{Source: "RETURN"},
		{Source: "ENDIF"},
		{Source: witnessDead},
	}}
	compiler := compileWitnesses(certificate)
	witness, ok := compiler.Witness([]int{5})
	if !ok {
		t.Fatal("multiply terminated region was rejected")
	}
	assertUnreachableCauses(t, witness.Causes, []UnreachableCause{
		{Kind: UnreachableCauseExplicitTransfer, Source: 1},
		{Kind: UnreachableCauseExplicitTransfer, Source: 3},
	})
}

func TestUnreachableWitnessCanonicalizesInputAndCauses(t *testing.T) {
	compiler := &UnreachableWitnessCompiler{
		nodes:     []Node{{Source: "IF FLAG"}, {Source: "RETURN"}, {Source: witnessDead}},
		reachable: []bool{true, true, false},
		potential: [][]int{{1}, {2}, nil},
		frontier: []unreachableFrontier{
			{target: 2, cause: UnreachableCause{Kind: UnreachableCauseExplicitTransfer, Source: 1}},
			{target: 2, cause: UnreachableCause{Kind: UnreachableCauseBranch, Source: 0}},
			{target: 2, cause: UnreachableCause{Kind: UnreachableCauseBranch, Source: 0}},
		},
	}
	witness, ok := compiler.Witness([]int{2})
	if !ok {
		t.Fatal("unreachable region was rejected")
	}
	assertUnreachableCauses(t, witness.Causes, []UnreachableCause{
		{Kind: UnreachableCauseBranch, Source: 0},
		{Kind: UnreachableCauseExplicitTransfer, Source: 1},
	})
	if _, ok := compiler.Witness([]int{2, 2}); ok {
		t.Fatal("duplicate region node was accepted")
	}
}

func TestUnreachableWitnessReportsStructuralAmbiguity(t *testing.T) {
	compiler := &UnreachableWitnessCompiler{
		nodes:     []Node{{Source: witnessLive}, {Source: "PRINTL detached"}},
		reachable: []bool{true, false},
		potential: make([][]int, 2),
	}
	witness, ok := compiler.Witness([]int{1})
	if !ok {
		t.Fatal("structurally detached region was rejected")
	}
	assertUnreachableCauses(t, witness.Causes, []UnreachableCause{
		{Kind: UnreachableCauseStructuralAmbiguity, Source: 0},
	})
}

func TestUnreachableWitnessOwnsAuthenticatedSource(t *testing.T) {
	certificate := CFGCertificate{Nodes: []Node{
		{Source: "RETURN", Command: "PRINT"},
		{Source: witnessDead, Command: "RESTART"},
	}}
	compiler := compileWitnesses(certificate)
	certificate.Nodes[0].Source = witnessLive
	witness, ok := compiler.Witness([]int{1})
	if !ok {
		t.Fatal("source mutation changed compiled witness")
	}
	assertUnreachableCauses(t, witness.Causes, []UnreachableCause{
		{Kind: UnreachableCauseExplicitTransfer, Source: 0},
	})

	forged := CFGCertificate{Nodes: []Node{
		{Source: witnessLive, Command: "RETURN"},
		{Source: witnessLive},
	}}
	if _, ok := compileWitnesses(forged).Witness([]int{1}); ok {
		t.Fatal("unauthenticated command forged an unreachable witness")
	}
}

func TestUnreachableWitnessRejectsMutatedCondition(t *testing.T) {
	certificate := CFGCertificate{Nodes: []Node{
		{Source: "IF 1", Condition: literalCertificate(0)},
		{Source: witnessLive},
		{Source: "ENDIF"},
	}}
	if _, ok := compileWitnesses(certificate).Witness([]int{1}); ok {
		t.Fatal("source-mismatched condition forged a branch witness")
	}
}

func TestUnreachableWitnessRejectsInvalidRegions(t *testing.T) {
	compiler := compileWitnesses(CFGCertificate{Nodes: []Node{{Source: "RETURN"}, {Source: witnessDead}}})
	for _, indexes := range [][]int{nil, {}, {-1}, {0}, {2}} {
		if _, ok := compiler.Witness(indexes); ok {
			t.Fatalf("invalid region %v was accepted", indexes)
		}
	}
	var nilCompiler *UnreachableWitnessCompiler
	if _, ok := nilCompiler.Witness([]int{0}); ok {
		t.Fatal("nil compiler accepted a region")
	}
}

func FuzzUnreachableWitnessDoesNotPanic(f *testing.F) {
	f.Add("RETURN", witnessDead, []byte{1})
	f.Add("IF 0", "ENDIF", []byte{0, 1, 255})
	f.Fuzz(func(t *testing.T, first, second string, raw []byte) {
		certificate := CFGCertificate{Nodes: []Node{
			{Source: first, Condition: literalCertificate(0)},
			{Source: second, Command: "RETURN", Target: "FORGED"},
		}}
		indexes := make([]int, len(raw))
		for i, value := range raw {
			indexes[i] = int(int8(value))
		}
		compileWitnesses(certificate).Witness(indexes)
	})
}

func assertUnreachableCauses(t *testing.T, got, want []UnreachableCause) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("causes = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("causes = %v, want %v", got, want)
		}
	}
}

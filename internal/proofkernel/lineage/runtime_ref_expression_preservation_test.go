package lineage

import (
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"strings"
	"testing"
)

func TestReadonlyRefPreservationRequiresEveryOccurrence(t *testing.T) {
	sources := runtimeRefExpressionSource{7: "IF F(TABLE,1)+F(TABLE,1)"}
	actual := runtimeRefExpressionActual()
	bundle, token := runtimeRefExpressionClaims(t)
	witness := RuntimeStatementPreservationWitness{Source: sources[7], Fact: "VALUE"}
	for ordinal := 0; ordinal < 2; ordinal++ {
		ref, ok := BindRuntimeRefExpressionPreservationAt(sources, 7, actual.Expression, actual, bundle, ordinal)
		if !ok {
			t.Fatalf("occurrence %d not bound", ordinal)
		}
		witness.Calls = append(witness.Calls, RuntimeExpressionCallPreservationWitness{Target: "F", Token: token, Revision: token.SourceRevision(), Ref: &ref})
	}
	if result := VerifyRuntimeStatementPreservation(witness); !result.Certified {
		t.Fatalf("valid pair rejected: %#v", result)
	}
	for _, calls := range [][]RuntimeExpressionCallPreservationWitness{
		witness.Calls[:1],
		{witness.Calls[0], witness.Calls[0]},
		{witness.Calls[0], witness.Calls[1], witness.Calls[1]},
	} {
		invalid := witness
		invalid.Calls = calls
		if VerifyRuntimeStatementPreservation(invalid).Certified {
			t.Fatal("incomplete or duplicate call witness accepted")
		}
	}
	for _, ordinal := range []int{-1, 2} {
		if _, ok := BindRuntimeRefExpressionPreservationAt(sources, 7, actual.Expression, actual, bundle, ordinal); ok {
			t.Fatal("invalid occurrence accepted")
		}
	}
}

type runtimeRefExpressionSource map[uint32]string

func (r runtimeRefExpressionSource) LookupEvaluationSource(statement uint32) (string, bool) {
	source, ok := r[statement]
	return source, ok
}

func runtimeRefExpressionClaims(t *testing.T, branch ...bool) (SummaryCallCapability, SummaryPreservationToken) {
	t.Helper()
	function := SummaryFunction{
		Name: "F", Header: "@F(USER_A,ARG)", Parameters: []string{"USER_A", "ARG"},
		RefParameters: []bool{true, false}, Declarations: []string{"#DIM REF USER_A,0"}, ReturnDirective: "#FUNCTION",
		CFG:             CFGCertificate{Nodes: []Node{{Source: "RETURNF USER_A:ARG"}}},
		ClaimExpression: "USER_A:ARG", ClaimDependencies: []uint64{3}, ClaimPure: true, ClaimMayReturn: true, ClaimEffects: summaryEffectEngine,
		RequestCapability: true,
	}
	if len(branch) != 0 && branch[0] {
		function.ClaimExpression = ""
		function.ClaimDependencies = nil
		function.RequestBranchReturn = true
		function.ReturnDirective = "#FUNCTION"
		function.CFG = CFGCertificate{Nodes: []Node{
			{Source: "IF ARG==0"}, {Source: "RETURNF USER_A:0"}, {Source: "ELSE"},
			{Source: "RETURNF USER_A:1"}, {Source: "ENDIF"},
		}}
	}
	claim := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"]
	if !claim.Capability.Valid() || !claim.Preservation.Valid() {
		t.Fatalf("fixture capability was not issued: fields=%v capability=%v preservation=%v", claim.Fields, claim.Capability.Valid(), claim.Preservation.Valid())
	}
	return SummaryCallCapability{Capability: claim.Capability, Revision: claim.Capability.SourceRevision()}, claim.Preservation
}

func runtimeRefExpressionCapability(t *testing.T) SummaryCallCapability {
	capability, _ := runtimeRefExpressionClaims(t)
	return capability
}

func TestRuntimeStatementPreservationAuthenticatesReadonlyRefOccurrence(t *testing.T) {
	for _, branch := range []bool{false, true} {
		t.Run(map[bool]string{false: "canonical", true: "branch"}[branch], func(t *testing.T) {
			testRuntimeRefPreservationMutations(t, branch)
		})
	}
}

func testRuntimeRefPreservationMutations(t *testing.T, branch bool) {
	sources := runtimeRefExpressionSource{7: "IF F(TABLE,1)"}
	actual := runtimeRefExpressionActual()
	bundle, token := runtimeRefExpressionClaims(t, branch)
	ref, ok := BindRuntimeRefExpressionPreservation(sources, 7, actual.Expression, actual, bundle)
	if !ok {
		t.Fatal("read-only REF occurrence was not bound")
	}
	witness := RuntimeStatementPreservationWitness{Source: sources[7], Fact: "VALUE",
		Calls: []RuntimeExpressionCallPreservationWitness{{Target: "F", Token: token, Revision: token.SourceRevision(), Ref: &ref}}}
	if result := VerifyRuntimeStatementPreservation(witness); !result.Certified {
		t.Fatalf("valid readonly REF call rejected: %#v", result)
	}
	for name, mutate := range map[string]func(*RuntimeRefExpressionPreservationWitness){
		"statement": func(w *RuntimeRefExpressionPreservationWitness) { w.Statement = 8 },
		"digest":    func(w *RuntimeRefExpressionPreservationWitness) { w.SourceDigest = "stale" },
		"operand":   func(w *RuntimeRefExpressionPreservationWitness) { w.Operand = 1 },
		"ordinal":   func(w *RuntimeRefExpressionPreservationWitness) { w.CallOrdinal = 1 },
		"actual":    func(w *RuntimeRefExpressionPreservationWitness) { w.Actual.Expression = "F(OTHER,1)" },
		"capability": func(w *RuntimeRefExpressionPreservationWitness) {
			w.Capability.Revision.Identity = "stale"
		},
	} {
		t.Run(name, func(t *testing.T) {
			copy := witness
			copy.Calls = append([]RuntimeExpressionCallPreservationWitness(nil), witness.Calls...)
			refCopy := *copy.Calls[0].Ref
			mutate(&refCopy)
			copy.Calls[0].Ref = &refCopy
			if result := VerifyRuntimeStatementPreservation(copy); result.Certified {
				t.Fatalf("mutated %s witness was accepted: %#v", name, result)
			}
		})
	}
}

func runtimeRefExpressionActual() SummaryActualWitness {
	declaration := "#DIM TABLE,3"
	return SummaryActualWitness{
		Expression: "F(TABLE,1)",
		Site: CallSiteWitness{
			Source: "CALL F(TABLE,1)", Command: "CALL", Target: "F",
			Actuals: []CallSiteActual{{Kind: CallSiteActualName, Name: "TABLE"}, {Kind: CallSiteActualInvalid}},
		},
		Declarations: map[int]proofsource.ArrayDeclarationWitness{0: {
			Source: declaration, File: "MAIN.ERB", Line: 1, Name: "TABLE", Size: 3, Dimension: 1, Digest: sourceDigest(declaration),
		}},
	}
}

func TestBindRuntimeRefExpressionPreservationBindsOccurrence(t *testing.T) {
	sources := runtimeRefExpressionSource{7: "LOCAL = F(TABLE,1)"}
	actual := runtimeRefExpressionActual()
	bundle := runtimeRefExpressionCapability(t)
	witness, ok := BindRuntimeRefExpressionPreservation(sources, 7, actual.Expression, actual, bundle)
	if !ok {
		t.Fatal("read-only REF occurrence was not bound")
	}
	if witness.Statement != 7 || witness.Operand != 1 || witness.CallOrdinal != 0 || witness.Parameter != 0 {
		t.Fatalf("unexpected binding: %+v", witness)
	}
}

func TestBindRuntimeRefExpressionPreservationRejectsWrongOccurrence(t *testing.T) {
	sources := runtimeRefExpressionSource{7: "LOCAL = F(TABLE,1) + F(OTHER,1)"}
	actual := runtimeRefExpressionActual()
	bundle, token := runtimeRefExpressionClaims(t)
	witness, ok := BindRuntimeRefExpressionPreservation(sources, 7, actual.Expression, actual, bundle)
	if !ok || witness.CallOrdinal != 0 {
		t.Fatalf("first occurrence binding = %+v, %v", witness, ok)
	}
	call := RuntimeExpressionCallPreservationWitness{Target: "F", Token: token, Revision: token.SourceRevision(), Ref: &witness}
	occurrences, parsed := runtimeSourceCallOccurrences(sources[7], NamePolicy{}, SyntaxPolicy{}, EngineCommon)
	if !parsed || len(occurrences) != 2 || runtimeStatementCallWitnessForOccurrence([]RuntimeExpressionCallPreservationWitness{call}, "F", "VALUE", &occurrences[0], sources[7], effectScope{}) != 0 {
		t.Fatal("matching call occurrence was rejected")
	}
	if runtimeStatementCallWitnessForOccurrence([]RuntimeExpressionCallPreservationWitness{call}, "F", "VALUE", &occurrences[1], sources[7], effectScope{}) >= 0 {
		t.Fatal("different call occurrence accepted")
	}
}

func TestBindRuntimeRefExpressionPreservationRejectsNestedOrPartialActual(t *testing.T) {
	bundle := runtimeRefExpressionCapability(t)
	valid := runtimeRefExpressionActual()
	if _, ok := BindRuntimeRefExpressionPreservation(runtimeRefExpressionSource{7: "LOCAL = " + valid.Expression}, 7, valid.Expression, valid, bundle); !ok {
		t.Fatal("valid REF actual baseline was rejected")
	}
	for _, expression := range []string{"F(TABLE,UNKNOWN())", "F(TABLE)"} {
		sources := runtimeRefExpressionSource{7: "LOCAL = " + expression}
		actual := runtimeRefExpressionActual()
		actual.Expression = expression
		actual.Site.Source = "CALL " + expression
		var ok bool
		actual.Site.Actuals, ok = parseCallSiteActuals(expression[strings.IndexByte(expression, '('):])
		if !ok {
			t.Fatalf("actuals did not parse: %s", expression)
		}
		if _, ok := BindRuntimeRefExpressionPreservation(sources, 7, actual.Expression, actual, bundle); ok {
			t.Fatalf("invalid source accepted: %s", expression)
		}
	}
}

func TestBindRuntimeRefExpressionPreservationRejectsWrongRankAndAlias(t *testing.T) {
	sources := runtimeRefExpressionSource{7: "IF F(TABLE,1)"}
	bundle := runtimeRefExpressionCapability(t)
	for name, declaration := range map[string]proofsource.ArrayDeclarationWitness{
		"rank": {
			Source: "#DIM TABLE,3,3", File: "MAIN.ERB", Line: 1, Name: "TABLE",
			Size: 3, Dimension: 2, Dimensions: []int{3, 3}, Digest: sourceDigest("#DIM TABLE,3,3"),
		},
		"alias": {
			Source: "#DIM REF TABLE,0", File: "MAIN.ERB", Line: 1, Name: "TABLE",
			Size: 0, Dimension: 1, Digest: sourceDigest("#DIM REF TABLE,0"),
		},
	} {
		t.Run(name, func(t *testing.T) {
			actual := runtimeRefExpressionActual()
			actual.Declarations[0] = declaration
			if _, ok := BindRuntimeRefExpressionPreservation(sources, 7, actual.Expression, actual, bundle); ok {
				t.Fatalf("invalid %s declaration accepted", name)
			}
		})
	}
}

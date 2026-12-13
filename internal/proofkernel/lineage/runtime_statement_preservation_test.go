package lineage

import (
	"strings"
	"testing"
)

const runtimeStatementOtherDeclaration = "#DIM OTHER"
const runtimeStatementTableDeclaration = "#DIM TABLE, 2"
const runtimeStatementTableFact = "$ARRAY:TABLE:0"
const runtimeStatementRefDeclaration = "#DIM REF ALIAS, 0"

func TestRuntimeStatementPreservationRejectsRHSXMLMutation(t *testing.T) {
	witness := RuntimeStatementPreservationWitness{
		Source: "USER_N = XML_GET(\"<root/>\", \"/missing\", ++USER_I)",
		Fact:   "USER_I",
		Declarations: []MutationDeclaration{
			{Name: "USER_N", Source: "#DIM USER_N"},
			{Name: "USER_I", Source: "#DIM USER_I"},
		},
	}
	if result := VerifyRuntimeStatementPreservation(witness); result.Certified || result.Failure != RuntimeFactLineageMutationConflict {
		t.Fatalf("RHS mutation preservation = %#v", result)
	}
}

func TestRuntimeStatementPreservationCertifiesUnrelatedStatements(t *testing.T) {
	tests := []RuntimeStatementPreservationWitness{
		{Source: "PRINTL text", Fact: "VALUE"},
		{Source: "PRINTL VALUE++", Fact: "VALUE"},
		{Source: `DT_ROW_ADD @"records", "owner", ARG, "slot", 0, "kind", 41, "value", VALUE,`, Fact: "OTHER"},
		{Source: `PRINTL SETVAR("VALUE", 2)`, Fact: "VALUE"},
		{Source: `PRINTPLAIN @"{USER()}"`, Fact: "VALUE"},
		{Source: "WAIT", Fact: "VALUE"},
		{Source: "IF ABS(FLAG:0)", Fact: "VALUE"},
		{Source: "IF (FLAG:0 & 1) != 0", Fact: "VALUE"},
		{Source: "SELECTCASE (FLAG:0)", Fact: "VALUE"},
		{Source: "OTHER = 2", Fact: "VALUE", Declarations: []MutationDeclaration{{Name: "OTHER", Source: runtimeStatementOtherDeclaration}}},
		{Source: "OTHER:INDEX = 2", Fact: "VALUE", Declarations: []MutationDeclaration{{Name: "OTHER", Source: "#DIM OTHER, 2"}}},
		{Source: "SETBIT OTHER, 4", Fact: "VALUE", Declarations: []MutationDeclaration{{Name: "OTHER", Source: runtimeStatementOtherDeclaration}}},
		{Source: "TIMES OTHER, 0.5", Fact: "VALUE", Declarations: []MutationDeclaration{{Name: "OTHER", Source: runtimeStatementOtherDeclaration}}},
	}
	for _, witness := range tests {
		if result := VerifyRuntimeStatementPreservation(witness); !result.Certified {
			t.Errorf("%q: result = %#v", witness.Source, result)
		}
	}
}

func TestRuntimeStatementPreservationRejectsOverlapAndUnknowns(t *testing.T) {
	tests := []struct {
		witness RuntimeStatementPreservationWitness
		failure RuntimeFactLineageFailureKind
	}{
		{RuntimeStatementPreservationWitness{Source: "WAIT", Fact: "RESULT"}, RuntimeFactLineageEffectOverlap},
		{RuntimeStatementPreservationWitness{Source: "VALUE = 2", Fact: "VALUE"}, RuntimeFactLineageMutationConflict},
		{RuntimeStatementPreservationWitness{Source: "TABLE:INDEX = 2", Fact: runtimeStatementTableFact, Declarations: []MutationDeclaration{{Name: "TABLE", Source: runtimeStatementTableDeclaration}}}, RuntimeFactLineageMutationConflict},
		{RuntimeStatementPreservationWitness{Source: "SETBIT VALUE, 4", Fact: "VALUE"}, RuntimeFactLineageMutationConflict},
		{RuntimeStatementPreservationWitness{Source: "OPAQUE 1", Fact: "VALUE"}, RuntimeFactLineageUnsupportedOpcode},
		{RuntimeStatementPreservationWitness{Source: "IF USER(1)", Fact: "VALUE"}, RuntimeFactLineageEvaluatedCallUnverified},
		{RuntimeStatementPreservationWitness{Source: "DT_SELECT \"table\"", Fact: "$ARRAY:RESULT:1"}, RuntimeFactLineageEffectOverlap},
	}
	for _, test := range tests {
		result := VerifyRuntimeStatementPreservation(test.witness)
		if result.Certified || result.Failure != test.failure {
			t.Errorf("%q: result = %#v, want %s", test.witness.Source, result, RuntimeFactLineageFailureName(test.failure))
		}
	}
}

func TestRuntimeStatementPreservationRejectsScalarElementZeroAlias(t *testing.T) {
	declarations := []MutationDeclaration{{Name: "VALUE", Source: "#DIM VALUE,2"}}
	for _, test := range []struct {
		source string
		fact   string
	}{
		{source: "VALUE = 1", fact: "$ARRAY:VALUE:0"},
		{source: "VALUE:0 = 1", fact: "VALUE"},
		{source: "VALUE:0++", fact: "VALUE"},
	} {
		result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{
			Source: test.source, Fact: test.fact, Declarations: declarations,
		})
		if result.Certified || result.Failure != RuntimeFactLineageMutationConflict {
			t.Fatalf("%s preserving %s: %#v", test.source, test.fact, result)
		}
	}
}

func TestRepeatCounterWritesDoNotPreserveCountZero(t *testing.T) {
	for _, source := range []string{"REPEAT 1", "REND"} {
		for _, fact := range []string{"COUNT", "$ARRAY:COUNT:0"} {
			result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: source, Fact: fact})
			if result.Certified || result.Failure != RuntimeFactLineageMutationConflict {
				t.Fatalf("%s preserving %s: %#v", source, fact, result)
			}
		}
	}
}

func TestRuntimeStatementPreservationUsesExactMutationNames(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}
	declarations := []MutationDeclaration{{Name: "V", Source: "#DIM V, 2"}, {Name: "v", Source: "#DIM v, 100"}}
	if result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{
		Source: "V:99 = 0", Fact: "$ARRAY:v:99", NamePolicy: policy, SyntaxPolicy: SyntaxPolicy{Configured: true}, Declarations: declarations,
	}); !result.Certified {
		t.Fatalf("different exact array name was rejected: %#v", result)
	}
	if result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{
		Source: "v:99 = 0", Fact: "$ARRAY:v:99", NamePolicy: policy, SyntaxPolicy: SyntaxPolicy{Configured: true}, Declarations: declarations,
	}); result.Certified || result.Failure != RuntimeFactLineageMutationConflict {
		t.Fatalf("same exact array name was accepted: %#v", result)
	}
}

func TestRuntimeStatementPreservationDoesNotTreatExactUserNameAsBuiltin(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}
	result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{
		Source: "IF abs(1)", Fact: "VALUE", NamePolicy: policy,
	})
	if result.Certified || result.Failure != RuntimeFactLineageEvaluatedCallUnverified {
		t.Fatalf("exact user abs was treated as builtin: %#v", result)
	}
	if result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{
		Source: "IF ABS(1)", Fact: "VALUE", NamePolicy: policy,
	}); !result.Certified {
		t.Fatalf("canonical builtin ABS was rejected: %#v", result)
	}
}

func TestRawNonWaitOutputPreservesResult(t *testing.T) {
	for _, source := range []string{"PRINT text", "PRINTL text", "PRINTK text", "PRINTC text"} {
		if result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: source, Fact: "RESULT"}); !result.Certified {
			t.Errorf("%s did not preserve RESULT: %#v", source, result)
		}
	}
	for _, source := range []string{"PRINTW text", "PRINTKW text", "PRINTDW text", "PRINTFORMW text", "PRINTFORMS text", "WAIT"} {
		if result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: source, Fact: "RESULT"}); result.Certified {
			t.Errorf("%s preserved RESULT across a wait/evaluated boundary: %#v", source, result)
		}
	}
}

func TestRawOutputResultProofRejectsGeneratedContractDrift(t *testing.T) {
	original := append([]VerifierContractVariant(nil), CommandVerifierContractOverloads["PRINTL"]...)
	if len(original) != 1 {
		t.Fatalf("PRINTL command variants = %d", len(original))
	}
	t.Cleanup(func() { CommandVerifierContractOverloads["PRINTL"] = original })
	variant := original[0]
	variant.Availability.Emuera1824 = false
	CommandVerifierContractOverloads["PRINTL"] = []VerifierContractVariant{variant}
	if result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: "PRINTL text", Fact: "RESULT"}); result.Certified {
		t.Fatal("RESULT preservation ignored missing 1824 contract support")
	}
}

func TestOutputPreservesSelectorOnlyAfterExpressionVerification(t *testing.T) {
	for _, source := range []string{"PRINTW text", "PRINTFORMW {ABS(1)}"} {
		if !VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: source, Fact: "TARGET"}).Certified {
			t.Fatalf("safe output discarded TARGET: %s", source)
		}
	}
	for _, source := range []string{`PRINTFORMW {SETVAR("TARGET", 1)}`, `PRINTFORMW {UNKNOWN()}`, `PRINTFORMSW NAME`} {
		if VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: source, Fact: "TARGET"}).Certified {
			t.Fatalf("unverified output preserved TARGET: %s", source)
		}
	}
}

func TestFormattedWaitOutputCanPreserveAuthenticatedCharacterFact(t *testing.T) {
	for _, source := range []string{"PRINTFORMW text", `PRINTFORMW {ABS(1)}`} {
		witness := RuntimeStatementPreservationWitness{Source: source, Fact: "$ARRAY:CFLAG:0"}
		if result := VerifyCharacterObservation(witness); !result {
			t.Errorf("%s did not preserve character fact", source)
		}
	}
	for _, source := range []string{`PRINTFORMW {SETVAR("VALUE", 2)}`, `PRINTFORMSW "text"`} {
		if VerifyCharacterObservation(RuntimeStatementPreservationWitness{Source: source, Fact: "$ARRAY:CFLAG:0"}) {
			t.Errorf("%s preserved character fact without an authenticated formatted read", source)
		}
	}
}

func TestRuntimeStatementPreservationRejectsContractDrift(t *testing.T) {
	original := append([]VerifierContractVariant(nil), CommandVerifierContractOverloads["WAIT"]...)
	if len(original) != 1 {
		t.Fatalf("WAIT command variants = %d", len(original))
	}
	contract := original[0].Contract
	contract.Disposition = "conservative"
	CommandVerifierContractOverloads["WAIT"][0].Contract = contract
	t.Cleanup(func() { CommandVerifierContractOverloads["WAIT"] = original })
	result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: "WAIT", Fact: "VALUE"})
	if result.Failure != RuntimeFactLineageContractUnverified {
		t.Fatalf("result = %#v", result)
	}
}

func TestRuntimeStatementPreservationAuthenticatesEmbeddedCall(t *testing.T) {
	tokens := preservationTokens(t)
	witness := RuntimeStatementPreservationWitness{
		Source: "IF SAFE(1)", Fact: "VALUE",
		Calls: []RuntimeExpressionCallPreservationWitness{{Target: "SAFE", Token: tokens["safe"], Revision: tokens["safe"].SourceRevision()}},
	}
	if result := VerifyRuntimeStatementPreservation(witness); !result.Certified {
		t.Fatalf("result = %#v", result)
	}
	witness.Calls[0].Token = tokens["write"]
	if result := VerifyRuntimeStatementPreservation(witness); result.Failure != RuntimeFactLineageEvaluatedCallUnverified {
		t.Fatalf("forged call result = %#v", result)
	}
}

func TestRuntimeStatementPreservationRejectsEmbeddedWrites(t *testing.T) {
	for _, source := range []string{
		`IF SETVAR("VALUE", 2)`,
		`IF (SETVAR("VALUE", 2))`,
		`IF VARSETEX("VALUE", 2)`,
		`IF STRFORM("{USER()}") == ""`,
		`IF GETVAR("TABLE:USER()")`,
		`IF GETVARS("TEXT:USER()") == ""`,
		`PRINTFORMS "{USER()}"`,
		`PRINTFORM {SETVAR("VALUE", 2)}`,
		`PRINTFORM %STRFORM(@"{SETVAR("VALUE", 2)}")%`,
	} {
		if got := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: source, Fact: "VALUE"}); got.Certified {
			t.Errorf("write certified as preserving VALUE: %s", source)
		}
	}
}

func TestRuntimeStatementPreservationRejectsExpressionMutations(t *testing.T) {
	declarations := []MutationDeclaration{
		{Name: "VALUE", Source: "#DIM VALUE"},
		{Name: "OTHER", Source: "#DIM OTHER"},
	}
	for _, source := range []string{"OTHER = VALUE++", "IF ++VALUE", "PRINTV ++VALUE", "PRINTV OTHER++, VALUE++", "PRINTV ABS(VALUE++)", "OTHER:(VALUE++) = 1"} {
		if result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{
			Source: source, Fact: "VALUE", Declarations: declarations,
		}); result.Certified {
			t.Errorf("%s preserved VALUE: %#v", source, result)
		}
	}
	for _, source := range []string{"OTHER = OTHER++", "IF 0 && VALUE++", "IF 1 ? OTHER++ # VALUE++"} {
		if result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{
			Source: source, Fact: "VALUE", Declarations: declarations,
		}); !result.Certified {
			t.Errorf("%s did not preserve VALUE: %#v", source, result)
		}
	}
}

func TestHTMLSubstringPreservationUsesEvaluatedOutputFact(t *testing.T) {
	for _, test := range []struct {
		source, fact string
		want         bool
	}{
		{`USER_TEXT '= HTML_SUBSTRING("text", 1)`, "RESULTS", false},
		{`USER_TEXT '= HTML_SUBSTRING("text", 1)`, "$ARRAY:RESULTS:1", false},
		{`USER_TEXT '= HTML_SUBSTRING("text", 1)`, "RESULT", true},
		{`IF 0 && STRLEN(HTML_SUBSTRING("text", 1))`, "RESULTS", true},
		{`IF 1 || STRLEN(HTML_SUBSTRING("text", 1))`, "RESULTS", true},
		{`IF FLAG:0 && STRLEN(HTML_SUBSTRING("text", 1))`, "RESULTS", false},
		{`IF 0 && STRLEN(HTML_SUBSTRING("dead", 1)) || STRLEN(HTML_SUBSTRING("live", 1))`, "RESULTS", false},
	} {
		got := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: test.source, Fact: test.fact, Profile: EngineEmueraEM,
			Declarations: []MutationDeclaration{{Name: "USER_TEXT", Source: "#DIMS USER_TEXT"}}}).Certified
		if got != test.want {
			t.Errorf("%s / %s: certified=%v, want %v", test.source, test.fact, got, test.want)
		}
	}
	raw := `PRINTL HTML_SUBSTRING("text", 1)`
	if RuntimeStatementEvaluatesSource(raw) || !VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: raw, Fact: "VALUE"}).Certified {
		t.Fatal("raw PRINTL was treated as an evaluated method call")
	}
}

func TestMapGetKeysCommandCannotPreserveResults(t *testing.T) {
	if result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: `MAP_GETKEYS "m"`, Fact: "VALUE", Profile: EngineEmueraEM}); !result.Certified {
		t.Fatalf("unrelated scalar baseline was rejected: %#v", result)
	}
	for _, source := range []string{`MAP_GETKEYS "m"`, `MAP_GETKEYS "m", 0`, `MAP_GETKEYS "m", OUT, 0`, `MAP_GETKEYS "m", OUT, 1`} {
		for _, fact := range []string{"RESULTS", "$ARRAY:RESULTS:0"} {
			result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{
				Source: source, Fact: fact, Profile: EngineEmueraEM,
				Declarations: []MutationDeclaration{{Name: "OUT", Source: "#DIMS OUT, 2"}},
			})
			if result.Certified || result.Failure != RuntimeFactLineageEffectOverlap {
				t.Errorf("%s / %s: expected engine-write conflict: %#v", source, fact, result)
			}
		}
	}
	initial := `RESULTS '= "old"`
	witness := RuntimeFactLineageWitness{
		CFG:  CFGCertificate{Profile: EngineEmueraEM, Nodes: []Node{{Source: initial}, {Source: `IF RESULTS == "old"`}}},
		Node: 1, Fact: "RESULTS", Value: String("old"),
		Transitions: []RuntimeFactTransition{{Node: 0, Witness: RuntimeFactWitness{
			Kind: RuntimeFactDirectAssignment, Source: initial, Fact: "RESULTS", Target: "RESULTS", Value: String("old"),
		}}},
	}
	if !VerifyRuntimeFactLineage(witness) {
		t.Fatalf("source-bound RESULTS baseline was rejected: %#v", DiagnoseRuntimeFactLineage(witness))
	}
	command := `MAP_GETKEYS "m", OUT, 0`
	witness.CFG.Nodes = []Node{{Source: initial}, {Source: command}, {Source: `IF RESULTS == "old"`}}
	witness.Node = 2
	witness.Transitions = append(witness.Transitions, RuntimeFactTransition{Node: 1, PreserveStatement: &RuntimeStatementPreservationWitness{
		Source: command, Fact: "RESULTS", Profile: EngineEmueraEM, Declarations: []MutationDeclaration{{Name: "OUT", Source: "#DIMS OUT, 2"}},
	}})
	if VerifyRuntimeFactLineage(witness) {
		t.Fatal("stale RESULTS lineage crossed a method command")
	}
}

func TestMapGetKeysRefOutputCannotPreserveResults(t *testing.T) {
	source := `USER_TEXT '= MAP_GETKEYS("m",USER_REF,1)`
	declarations := []MutationDeclaration{
		{Name: "USER_N", Source: "#DIM USER_N"},
		{Name: "USER_TEXT", Source: "#DIMS USER_TEXT"},
		{Name: "USER_REF", Source: "#DIMS REF USER_REF,0"},
	}
	if result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: source, Fact: "USER_N", Profile: EngineEmueraEM, Declarations: declarations}); !result.Certified {
		t.Fatalf("unrelated scalar was rejected: %#v", result)
	}
	for _, fact := range []string{"RESULTS", "$ARRAY:RESULTS:0"} {
		if result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: source, Fact: fact, Profile: EngineEmueraEM, Declarations: declarations}); result.Certified {
			t.Fatalf("REF output preserved %s: %#v", fact, result)
		}
	}
	initial := `RESULTS '= "old"`
	safe := `USER_TEXT '= "noop"`
	witness := RuntimeFactLineageWitness{
		CFG:  CFGCertificate{Profile: EngineEmueraEM, Nodes: []Node{{Source: initial}, {Source: safe}, {Source: `IF RESULTS == "old"`}}},
		Node: 2, Fact: "RESULTS", Value: String("old"),
		Transitions: []RuntimeFactTransition{
			{Node: 0, Witness: RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: initial, Fact: "RESULTS", Target: "RESULTS", Value: String("old")}},
			{Node: 1, PreserveStatement: &RuntimeStatementPreservationWitness{Source: safe, Fact: "RESULTS", Profile: EngineEmueraEM, Declarations: declarations}},
		},
	}
	if !VerifyRuntimeFactLineage(witness) {
		t.Fatalf("safe string assignment baseline rejected: %#v", DiagnoseRuntimeFactLineage(witness))
	}
	witness.CFG.Nodes[1].Source = source
	witness.Transitions[1].PreserveStatement.Source = source
	result := DiagnoseRuntimeFactLineage(witness)
	if result.Verified || result.Failure.Kind != RuntimeFactLineageEvaluatedCallUnverified || result.Failure.Target != "MAP_GETKEYS" {
		t.Fatalf("REF output did not reject stale RESULTS lineage: %#v", result)
	}
}

func TestMapGetKeysExpressionPreservesOnlyDisjointFacts(t *testing.T) {
	declarations := []MutationDeclaration{
		{Name: "USER_TEXT", Source: "#DIMS USER_TEXT"},
		{Name: "USER_N", Source: "#DIM USER_N"},
		{Name: "OUT", Source: "#DIMS OUT,2"},
		{Name: "USER_REF", Source: "#DIMS REF USER_REF,0"},
	}
	for _, test := range []struct {
		name, expression, fact string
		want                   bool
	}{
		{"one argument", `MAP_GETKEYS("m")`, "RESULTS", true},
		{"zero flag", `MAP_GETKEYS("m",0)`, "RESULTS", true},
		{"enabled implicit output", `MAP_GETKEYS("m",1)`, "RESULTS", false},
		{"disabled array output", `MAP_GETKEYS("m",OUT,0)`, "RESULTS", true},
		{"enabled disjoint array", `MAP_GETKEYS("m",OUT,1)`, "RESULTS", true},
		{"disabled REF output", `MAP_GETKEYS("m",USER_REF,0)`, "RESULTS", true},
		{"enabled REF output", `MAP_GETKEYS("m",USER_REF,1)`, "RESULTS", false},
		{"output aliases results", `MAP_GETKEYS("m",RESULTS,1)`, "RESULTS", false},
		{"output array", `MAP_GETKEYS("m",OUT,1)`, "$ARRAY:OUT:0", false},
		{"unrelated numeric", `MAP_GETKEYS("m",USER_REF,1)`, "USER_N", true},
		{"flag mutates fact", `MAP_GETKEYS("m",OUT,USER_N++)`, "USER_N", false},
		{"implicit result", `MAP_GETKEYS("m",OUT,1)`, "RESULT", false},
		{"disabled implicit result", `MAP_GETKEYS("m",OUT,0)`, "RESULT", true},
		{"nested map call", `MAP_GETKEYS(MAP_GETKEYS("m",1),OUT,0)`, "RESULTS", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := `USER_TEXT '= ` + test.expression
			result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: source, Fact: test.fact, Profile: EngineEmueraEM, Declarations: declarations})
			if result.Certified != test.want {
				t.Fatalf("%s / %s: certified=%v, want %v: %#v", source, test.fact, result.Certified, test.want, result)
			}
		})
	}
	for _, test := range []struct {
		name   string
		mutate func(*RuntimeStatementPreservationWitness)
	}{
		{"unknown profile", func(w *RuntimeStatementPreservationWitness) { w.Profile = EngineCommon }},
		{"missing output declaration", func(w *RuntimeStatementPreservationWitness) { w.Declarations = w.Declarations[:2] }},
		{"duplicate output declaration", func(w *RuntimeStatementPreservationWitness) {
			w.Declarations = append(w.Declarations, MutationDeclaration{Name: "OUT", Source: "#DIMS OUT,2"})
		}},
		{"unverified shadowing", func(w *RuntimeStatementPreservationWitness) { w.RequireFunctionShadowAuthority = true }},
		{"reference assignment target", func(w *RuntimeStatementPreservationWitness) { w.Declarations[0].Source = "#DIMS REF USER_TEXT,0" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			witness := RuntimeStatementPreservationWitness{Source: `USER_TEXT '= MAP_GETKEYS("m",OUT,1)`, Fact: "RESULTS", Profile: EngineEmueraEM, Declarations: append([]MutationDeclaration(nil), declarations...)}
			test.mutate(&witness)
			if result := VerifyRuntimeStatementPreservation(witness); result.Certified {
				t.Fatalf("uncertain source certified: %#v", result)
			}
		})
	}
}

func TestRuntimeStatementPreservationSourceAndTargetBoundaries(t *testing.T) {
	tests := []struct {
		source, fact string
		declarations []MutationDeclaration
		want         bool
	}{
		{"", "VALUE", nil, true},
		{"; comment", "VALUE", nil, true},
		{"@NEXT", "VALUE", nil, true},
		{"$LABEL", "VALUE", nil, true},
		{"WAIT", "", nil, false},
		{"MISSING:0 = 1", "VALUE", nil, false},
		{"ABS(1) = 2", "VALUE", nil, false},
		{"OTHER '= text", "VALUE", []MutationDeclaration{{Name: "OTHER", Source: runtimeStatementOtherDeclaration}}, false},
		{"TABLE:1 = 4", runtimeStatementTableFact, []MutationDeclaration{{Name: "TABLE", Source: runtimeStatementTableDeclaration}}, true},
		{"TABLE:0 = 4", runtimeStatementTableFact, []MutationDeclaration{{Name: "TABLE", Source: runtimeStatementTableDeclaration}}, false},
		{"TABLE = 4", runtimeStatementTableFact, []MutationDeclaration{{Name: "TABLE", Source: runtimeStatementTableDeclaration}}, false},
		{"ALIAS:0 = 4", runtimeStatementTableFact, []MutationDeclaration{{Name: "ALIAS", Source: runtimeStatementRefDeclaration}}, false},
		{"ALIAS = 4", runtimeStatementTableFact, []MutationDeclaration{{Name: "ALIAS", Source: runtimeStatementRefDeclaration}}, false},
		{"RESULT:0 = 4", runtimeStatementTableFact, []MutationDeclaration{{Name: "RESULT", Source: "#DIM REF RESULT, 0"}}, false},
		{"OTHER = 4", runtimeStatementTableFact, []MutationDeclaration{{Name: "OTHER", Source: runtimeStatementOtherDeclaration}, {Name: "OTHER", Source: "#DIM REF OTHER, 0"}}, false},
		{"TIMES ALIAS:0, 2", runtimeStatementTableFact, []MutationDeclaration{{Name: "ALIAS", Source: runtimeStatementRefDeclaration}}, false},
		{"TIMES", "VALUE", nil, false},
		{"TIMES UNKNOWN, 1", "VALUE", nil, false},
		{"TIMES OTHER, 1, 2", "VALUE", nil, false},
		{"SETVAR(\"VALUE\", 2)", "VALUE", nil, false},
		{"IF ABS(STRFORM(@\"{USER()}\"))", "VALUE", nil, false},
	}
	for _, test := range tests {
		t.Run(test.source+test.fact, func(t *testing.T) {
			got := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{
				Source: test.source, Fact: test.fact, Declarations: test.declarations,
			})
			if got.Certified != test.want {
				t.Fatalf("certified=%v, want %v: %+v", got.Certified, test.want, got)
			}
		})
	}
}

func TestArrayCopyPreservationTracksDynamicDestinationAlias(t *testing.T) {
	declarations := []MutationDeclaration{
		{Name: "SRC", Source: "#DIM SRC, 2"},
		{Name: "DST", Source: "#DIM DST, 2"},
		{Name: "OTHER", Source: "#DIM OTHER, 2"},
		{Name: "DEST", Source: "#DIMS DEST"},
	}
	if result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{
		Source: `ARRAYCOPY "SRC", "DST"`, Fact: "$ARRAY:OTHER:0", Declarations: declarations,
	}); !result.Certified {
		t.Fatalf("unrelated static destination rejected: %#v", result)
	}
	if result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{
		Source: `ARRAYCOPY "SRC", "DST"`, Fact: "$ARRAY:DST:0", Declarations: declarations,
	}); result.Certified {
		t.Fatalf("overlapping static destination preserved: %#v", result)
	}
	if result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{
		Source: `ARRAYCOPY "SRC", DEST`, Fact: "$ARRAY:OTHER:0", Declarations: declarations,
	}); result.Certified {
		t.Fatalf("unknown dynamic destination preserved: %#v", result)
	}
}

func TestArrayCopyPreservationChecksSourceContract(t *testing.T) {
	base := []MutationDeclaration{
		{Name: "SRC", Source: "#DIM SRC, 2"},
		{Name: "DST", Source: "#DIM DST, 2"},
		{Name: "OTHER", Source: "#DIM OTHER, 2"},
	}
	valid := RuntimeStatementPreservationWitness{
		Source: `ARRAYCOPY "SRC", "DST"`, Fact: "$ARRAY:OTHER:0", Declarations: base,
	}
	if result := VerifyRuntimeStatementPreservation(valid); !result.Certified {
		t.Fatalf("valid source/destination rejected: %#v", result)
	}
	for name, mutate := range map[string]func(*[]MutationDeclaration){
		"missing source": func(declarations *[]MutationDeclaration) {
			*declarations = (*declarations)[1:]
		},
		"scalar source": func(declarations *[]MutationDeclaration) {
			(*declarations)[0].Source = "#DIM SRC"
		},
		"rank mismatch": func(declarations *[]MutationDeclaration) {
			(*declarations)[0].Source = "#DIM SRC, 2, 2"
		},
		"type mismatch": func(declarations *[]MutationDeclaration) {
			(*declarations)[0].Source = "#DIMS SRC, 2"
		},
		"const destination": func(declarations *[]MutationDeclaration) {
			(*declarations)[1].Source = "#DIM CONST DST, 2"
		},
	} {
		t.Run(name, func(t *testing.T) {
			declarations := append([]MutationDeclaration(nil), base...)
			mutate(&declarations)
			if result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{
				Source: valid.Source, Fact: valid.Fact, Declarations: declarations,
			}); result.Certified {
				t.Fatalf("invalid source contract preserved: %#v", result)
			}
		})
	}
	constSource := append([]MutationDeclaration(nil), base...)
	constSource[0].Source = "#DIM CONST SRC, 2"
	if result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{
		Source: valid.Source, Fact: valid.Fact, Declarations: constSource,
	}); !result.Certified {
		t.Fatalf("const source was rejected: %#v", result)
	}
}

func TestRuntimeStatementPreservationRejectsExtraAndMissingCallClaims(t *testing.T) {
	function := preservationSummaryFunction("SAFE", "RETURNF 1")
	function.ReturnDirective = "#FUNCTION"
	other := preservationSummaryFunction("OTHER", "RETURNF 2")
	other.ReturnDirective = "#FUNCTION"
	claims := VerifySummaryClaims([]SummaryFunction{function, other}, nil)
	token, otherToken := claims["SAFE"].Preservation, claims["OTHER"].Preservation
	if !token.Valid() || !otherToken.Valid() {
		t.Fatal("expression functions did not issue preservation tokens")
	}
	call := RuntimeExpressionCallPreservationWitness{Target: "SAFE", Token: token, Revision: token.SourceRevision()}
	valid := RuntimeStatementPreservationWitness{Source: "IF SAFE()", Fact: "VALUE", Calls: []RuntimeExpressionCallPreservationWitness{call}}
	if !VerifyRuntimeStatementPreservation(valid).Certified {
		t.Fatal("matching call claim was rejected")
	}
	valid.Source = "IF SAFE() + OTHER()"
	valid.Calls = append(valid.Calls, RuntimeExpressionCallPreservationWitness{Target: "OTHER", Token: otherToken, Revision: otherToken.SourceRevision()})
	if !VerifyRuntimeStatementPreservation(valid).Certified {
		t.Fatal("complete pair of call claims was rejected")
	}
	for _, source := range []string{"IF ABS(1)", "IF SAFE() + SAFE()", "IF SAFE() + OTHER()"} {
		w := RuntimeStatementPreservationWitness{Source: source, Fact: "VALUE", Calls: []RuntimeExpressionCallPreservationWitness{call}}
		if got := VerifyRuntimeStatementPreservation(w); got.Certified {
			t.Fatalf("incomplete call claim certified: %s", source)
		}
	}
}

func TestDynamicSourceCannotPublishPreservationCapability(t *testing.T) {
	safe := preservationSummaryFunction("SAFE", "RETURN")
	user := preservationSummaryFunction("USER", "RETURNF 0")
	user.ReturnDirective = "#FUNCTION"
	if !VerifySummaryClaims([]SummaryFunction{safe, user}, nil)["SAFE"].Preservation.Valid() {
		t.Fatal("safe function did not issue preservation")
	}
	for _, source := range []string{
		`LOCALS '= STRFORM("{USER()}")`,
		`LOCAL = GETVAR("TABLE:USER()")`,
		`PRINTFORMS "{USER()}"`,
	} {
		function := preservationSummaryFunction("SAFE", source)
		function.CFG.Nodes = append(function.CFG.Nodes, Node{Source: "RETURN"})
		claim := VerifySummaryClaims([]SummaryFunction{function, user}, nil)["SAFE"]
		if snapshot, ok := claim.Preservation.Snapshot(); ok && snapshot.Function != "" {
			t.Fatalf("dynamic source published preservation: %s", source)
		}
	}
	if runtimeFactSourceCallsPreserve("IF STRFORM(\"{USER()}\") == \"\"") {
		t.Fatal("structural shortcut ignored dynamic source")
	}
}

func FuzzRuntimeStatementHiddenMutation(f *testing.F) {
	for _, seed := range []uint8{0, 1, 2, 3, 8, 255} {
		f.Add(seed, false)
		f.Add(seed, true)
	}
	f.Fuzz(func(t *testing.T, depth uint8, raw bool) {
		level := int(depth % 12)
		text := strings.Repeat("(", level) + `SETVAR("VALUE", 2)` + strings.Repeat(")", level)
		source := "IF " + text
		if raw {
			source = "PRINTL " + text
		}
		got := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: source, Fact: "VALUE"})
		if got.Certified != raw {
			t.Fatalf("incorrect evaluation policy for %q: %+v", source, got)
		}
	})
}

func TestMutationEvidenceCannotFallBackPastRefOrShadowDeclarations(t *testing.T) {
	for _, name := range []string{"ALIAS", "RESULT", "LOCAL"} {
		declarations := []MutationDeclaration{{Name: name, Source: "#DIM REF " + name + ", 0"}}
		for _, suffix := range []string{"", ":0"} {
			target := name + suffix
			claim := RuntimeMutationClaim{Source: target + " = 4", Target: target, Kind: RuntimeMutationDirectAssignment}
			if got := VerifyRuntimeMutation(claim, declarations); got == RuntimeMutationCertified {
				t.Fatalf("REF alias certified: %s", target)
			}
		}
	}
}

func TestMutationRejectsMalformedOrDuplicateDeclarationEvidence(t *testing.T) {
	claim := RuntimeMutationClaim{Source: "OTHER = 4", Target: "OTHER", Kind: RuntimeMutationDirectAssignment}
	for _, source := range []string{"#DIM", "#DIM OTHER, (", "#DIM DIFFERENT"} {
		declarations := []MutationDeclaration{{Name: "OTHER", Source: source}}
		if got := VerifyRuntimeMutation(claim, declarations); got == RuntimeMutationCertified {
			t.Fatalf("invalid declaration certified: %s", source)
		}
	}
	declaration := MutationDeclaration{Name: "OTHER", Source: runtimeStatementOtherDeclaration}
	if got := VerifyRuntimeMutation(claim, []MutationDeclaration{declaration, declaration}); got == RuntimeMutationCertified {
		t.Fatal("duplicate declaration certified")
	}
	claim.Kind = RuntimeMutationKind(255)
	if got := VerifyRuntimeMutation(claim, []MutationDeclaration{declaration}); got == RuntimeMutationCertified {
		t.Fatal("unknown mutation kind certified")
	}
}

func TestStatementRejectsOutOfRangeContractMutationSlots(t *testing.T) {
	original := append([]VerifierContractVariant(nil), CommandVerifierContractOverloads["TIMES"]...)
	if len(original) != 1 {
		t.Fatalf("TIMES command variants = %d", len(original))
	}
	t.Cleanup(func() { CommandVerifierContractOverloads["TIMES"] = original })
	for _, index := range []int{-1, 2} {
		contract := original[0].Contract
		contract.MutationTargets = []int{index}
		CommandVerifierContractOverloads["TIMES"][0].Contract = contract
		got := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: "TIMES OTHER, 2", Fact: "VALUE"})
		if got.Certified || got.Failure != RuntimeFactLineageMutationTargetUnknown {
			t.Fatalf("invalid mutation slot accepted: %+v", got)
		}
	}
}

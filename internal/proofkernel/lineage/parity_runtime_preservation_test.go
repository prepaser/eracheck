package lineage

import "testing"

func TestMetadataSelectorsPreserveFactsWithoutCallWitnesses(t *testing.T) {
	for _, test := range []struct {
		expression string
		profile    EngineProfile
		want       bool
	}{
		{`GETNUM(USER_T:MUTATE(), "KEY")`, EngineCommon, true},
		{`ERDNAME(USER_T:MUTATE(), 0)`, EngineEmueraEM, true},
		{`ERDNAME(USER_T:MUTATE(), 0)`, EngineEmuera1824, false},
		{`GETNUM(USER_T:MUTATE(), "KEY") + MUTATE()`, EngineCommon, false},
		{`GETNUM(USER_T:0, MUTATE())`, EngineCommon, false},
		{`GETNUM(USER_T:0, "KEY", MUTATE())`, EngineEmueraEM, false},
	} {
		witness := RuntimeStatementPreservationWitness{
			Source: "USER_N = " + test.expression, Fact: "USER_I", Profile: test.profile,
			Declarations: []MutationDeclaration{{Name: "USER_N", Source: "#DIM USER_N"}},
		}
		if got := VerifyRuntimeStatementPreservation(witness).Certified; got != test.want {
			t.Errorf("%s: preservation=%v, want %v", test.expression, got, test.want)
		}
		if got := verifyEvaluatedSourcePreservation(witness, "USER_N,"+test.expression, false); got != test.want {
			t.Errorf("%s: evaluated preservation=%v, want %v", test.expression, got, test.want)
		}
	}
}

func TestPureFormattedSummaryPreservesNonWaitOutputFact(t *testing.T) {
	functions := []SummaryFunction{
		{
			Name: "ITEM_LABEL", Header: "@ITEM_LABEL(ARG)", Parameters: []string{"ARG"}, RefParameters: []bool{false},
			ParameterDefaults: []string{""}, ParameterOptional: []bool{true},
			StringReturn: true, ReturnDirective: "#FUNCTIONS", CFG: CFGCertificate{Nodes: []Node{{Source: "#FUNCTIONS"}, {Source: `RETURNF "item"`}}},
			ClaimMayReturn: true, ClaimPure: true,
		},
		{
			Name: "ITEM_LABEL_TR", Header: "@ITEM_LABEL_TR(ARG)", Parameters: []string{"ARG"}, RefParameters: []bool{false},
			ParameterDefaults: []string{""}, ParameterOptional: []bool{true},
			StringReturn: true, ReturnDirective: "#FUNCTIONS", CFG: CFGCertificate{Nodes: []Node{{Source: "#FUNCTIONS"}, {Source: `RETURNF @"%ITEM_LABEL(ARG)%"`}}},
			Calls: map[int][]SummaryCall{1: {{Target: "ITEM_LABEL"}}}, ClaimMayReturn: true, ClaimPure: true,
		},
	}
	claims := VerifySummaryClaims(functions, nil)
	token := claims["ITEM_LABEL_TR"].Preservation
	if !token.Valid() {
		t.Fatal("pure formatted wrapper did not receive a preservation token")
	}
	witness := RuntimeStatementPreservationWitness{
		Source: `PRINTFORM %ITEM_LABEL_TR(1)%`, Fact: "VALUE",
		Calls: []RuntimeExpressionCallPreservationWitness{{Target: "ITEM_LABEL_TR", Token: token, Revision: token.SourceRevision()}},
	}
	if result := VerifyRuntimeStatementPreservation(witness); !result.Certified {
		t.Fatalf("non-wait formatted output did not preserve VALUE: %+v", result)
	}
	if witness.Source = `PRINTFORMW %ITEM_LABEL_TR(1)%`; VerifyRuntimeStatementPreservation(witness).Certified {
		t.Fatal("wait output preserved VALUE")
	}
	for _, source := range []string{`PRINTFORMS %ITEM_LABEL_TR(1)%`} {
		witness.Source = source
		if result := VerifyRuntimeStatementPreservation(witness); !result.Certified {
			t.Fatalf("literal/wait formatted output rejected unexpectedly for %q: %+v", source, result)
		}
	}
}

package lineage

import "testing"

func TestRuntimeFactCallPreservation(t *testing.T) {
	tokens := preservationTokens(t)
	for _, test := range []struct {
		name string
		w    RuntimeFactCallPreserveWitness
		want bool
	}{
		{"safe scalar", RuntimeFactCallPreserveWitness{Site: CallSiteWitness{Source: "CALL SAFE", Command: "CALL", Target: "SAFE"}, Fact: "VALUE", Token: tokens["safe"]}, true},
		{"safe resource", RuntimeFactCallPreserveWitness{Site: CallSiteWitness{Source: "CALL SAFE", Command: "CALL", Target: "SAFE"}, Fact: "$STATE:MAP:items", Token: tokens["safe"]}, true},
		{"global write unrelated", RuntimeFactCallPreserveWitness{Site: CallSiteWitness{Source: "CALL WRITE", Command: "CALL", Target: "WRITE"}, Fact: "OTHER", Token: tokens["write"]}, true},
		{"global write overlap", RuntimeFactCallPreserveWitness{Site: CallSiteWitness{Source: "CALL WRITE", Command: "CALL", Target: "WRITE"}, Fact: "VALUE", Token: tokens["write"]}, false},
		{"engine overlap", RuntimeFactCallPreserveWitness{Site: CallSiteWitness{Source: "CALL ENGINE", Command: "CALL", Target: "ENGINE"}, Fact: "RESULT", Token: tokens["engine"]}, false},
		{"character overlap", RuntimeFactCallPreserveWitness{Site: CallSiteWitness{Source: "CALL CHARACTER", Command: "CALL", Target: "CHARACTER"}, Fact: "CHARANUM", Token: tokens["character"]}, false},
		{"exact REF actual", RuntimeFactCallPreserveWitness{Site: CallSiteWitness{Source: "CALL REF(OUT)", Command: "CALL", Target: "REF", Actuals: []CallSiteActual{{Kind: CallSiteActualName, Name: "OUT"}}}, Fact: "OTHER", Token: tokens["ref"]}, true},
		{"dynamic REF actual", RuntimeFactCallPreserveWitness{Site: CallSiteWitness{Source: "CALL REF(VALUES:INDEX)", Command: "CALL", Target: "REF", Actuals: []CallSiteActual{{Kind: CallSiteActualElement, Name: "VALUES"}}}, Fact: "OTHER", Token: tokens["ref"]}, false},
		{"qualified current-owner REF overlap", RuntimeFactCallPreserveWitness{Site: CallSiteWitness{Source: "CALL REFWRITE(ARG@MAIN)", Command: "CALL", Target: "REFWRITE", FunctionIdentity: "fixture.ERB:1:@MAIN", FunctionOwner: "MAIN", Actuals: []CallSiteActual{{Kind: CallSiteActualName, Name: "ARG@MAIN"}}}, Fact: "ARG", Token: tokens["refwrite"]}, false},
		{"optional", RuntimeFactCallPreserveWitness{Site: CallSiteWitness{Source: "TRYCALL SAFE", Command: "TRYCALL", Target: "SAFE", Optional: true}, Fact: "VALUE", Token: tokens["safe"]}, false},
		{"forged target", RuntimeFactCallPreserveWitness{Site: CallSiteWitness{Source: "CALL OTHER", Command: "CALL", Target: "OTHER"}, Fact: "VALUE", Token: tokens["safe"]}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			test.w.Revision = test.w.Token.SourceRevision()
			if got := VerifyRuntimeFactCallPreservation(test.w); got != test.want {
				t.Fatalf("preservation = %v, want %v", got, test.want)
			}
		})
	}
}

func TestRuntimeFactCallPreservationChecksActualEvaluationMutations(t *testing.T) {
	token := preservationTokens(t)["safe"]
	for _, test := range []struct {
		source, fact string
		want         bool
	}{{"CALL SAFE(TABLE:VALUE)", "VALUE", true}, {"CALL SAFE, TABLE:(VALUE++)", "VALUE", false}, {"CALL SAFE, TABLE:(OTHER++)", "VALUE", true}, {"CALL SAFE(TABLE:(VALUE++))", "VALUE", false}, {"CALL SAFE(TABLE:(OTHER++))", "VALUE", true}, {"CALL SAFE(TABLE:(0 && VALUE++))", "VALUE", true}, {"CALL SAFE(TABLE:(1 ? OTHER++ # VALUE++))", "VALUE", true}, {`CALL SAFE(TABLE:GETNUM(ITEMPRICE:(VALUE++), "key"))`, "VALUE", true}} {
		t.Run(test.source, func(t *testing.T) {
			_, operands := sourceCommand(test.source)
			actuals, ok := parseCallSiteActuals(operands[len("SAFE"):])
			if !ok {
				t.Fatal("call actuals did not parse")
			}
			witness := RuntimeFactCallPreserveWitness{Site: CallSiteWitness{Source: test.source, Command: "CALL", Target: "SAFE", Actuals: actuals}, Fact: test.fact, Token: token, Revision: token.SourceRevision()}
			if got := VerifyRuntimeFactCallPreservation(witness); got != test.want {
				t.Fatalf("preservation = %t, want %t", got, test.want)
			}
		})
	}
}

func TestRuntimeFactCallPreservationChecksRootUserActuals(t *testing.T) {
	claims := VerifySummaryClaims([]SummaryFunction{preservationSummaryFunction("GETNUM", "RETURN"), preservationSummaryFunction("MATCH", "RETURN")}, nil)
	for _, name := range []string{"GETNUM", "MATCH"} {
		token := claims[name].Preservation
		if !token.Valid() {
			t.Fatalf("missing %s preservation token", name)
		}
		actuals, ok := parseCallSiteActuals(`(VALUE++, "key")`)
		if !ok {
			t.Fatal("root actuals did not parse")
		}
		if VerifyRuntimeFactCallPreservation(RuntimeFactCallPreserveWitness{Site: CallSiteWitness{Source: "CALL " + name + `(VALUE++, "key")`, Command: "CALL", Target: name, Actuals: actuals}, Fact: "VALUE", Token: token, Revision: token.SourceRevision()}) {
			t.Fatalf("user callee %s skipped its mutating first actual", name)
		}
	}
}

func TestSummaryPreservationRefElementZeroAliasesBareFact(t *testing.T) {
	whole := []CallSiteActual{{Kind: CallSiteActualName, Name: "TABLE"}}
	element := []CallSiteActual{{Kind: CallSiteActualElement, Name: "TABLE", Suffix: ":0", Exact: true}}
	if !summaryRefElementOverlaps(whole, 0, ":0", "TABLE", NamePolicy{}) || !summaryRefWholeOverlaps(element, 0, "TABLE", NamePolicy{}) {
		t.Fatal("element-zero REF overlap was not authenticated")
	}
}

func TestSummaryPreservationTreatsCharacterSelectorShapesAsOverlapping(t *testing.T) {
	fact := "$ARRAY:USER_C:1"
	globals := []MutationTarget{{Kind: MutationGlobalElement, Name: "USER_C", Suffix: ":0:1"}}
	if !summaryPreservationMutationOverlap(globals, nil, fact, NamePolicy{}) {
		t.Fatal("different selector ranks of the same character variable were treated as disjoint")
	}
	actual := []CallSiteActual{{Kind: CallSiteActualName, Name: "USER_C"}}
	if !summaryRefElementOverlaps(actual, 0, ":0:1", fact, NamePolicy{}) {
		t.Fatal("REF write with an explicit character selector was treated as disjoint")
	}
	if summaryRefElementOverlaps(actual, 0, ":2", fact, NamePolicy{}) {
		t.Fatal("separate exact elements with the same rank were treated as overlapping")
	}
	if !summaryRefElementOverlaps([]CallSiteActual{{Kind: CallSiteActualElement, Name: "USER_C"}}, 0, ":2", fact, NamePolicy{}) {
		t.Fatal("unresolved REF actual was treated as disjoint")
	}
}

func TestIndexedRefActualUsesWholeArray(t *testing.T) {
	actual := []CallSiteActual{{Kind: CallSiteActualElement, Name: "TABLE", Suffix: ":1", Exact: true}}
	if !summaryRefWholeOverlaps(actual, 0, "$ARRAY:TABLE:0", NamePolicy{}) ||
		!summaryRefElementOverlaps(actual, 0, ":0", "$ARRAY:TABLE:0", NamePolicy{}) ||
		summaryRefElementOverlaps(actual, 0, ":0", "$ARRAY:TABLE:1", NamePolicy{}) {
		t.Fatal("indexed REF actual did not use the callee's array coordinates")
	}
	if got := callRefFactWithOwner(actual, "", 0); got != "TABLE" {
		t.Fatalf("whole REF fact = %q", got)
	}
	if got := callRefElementFact(actual, 0, ":0"); got != "$ARRAY:TABLE:0" {
		t.Fatalf("REF element fact = %q", got)
	}
}

func TestRuntimeFactCallPreservationRequiresRevision(t *testing.T) {
	token := preservationTokens(t)["safe"]
	if VerifyRuntimeFactCallPreservation(RuntimeFactCallPreserveWitness{Site: CallSiteWitness{Source: "CALL SAFE", Command: "CALL", Target: "SAFE"}, Fact: "VALUE", Token: token}) {
		t.Fatal("preservation without source revision was accepted")
	}
}

func TestCharacterCallCannotPreserveUnboundUserArray(t *testing.T) {
	token := preservationTokens(t)["character"]
	witness := RuntimeFactCallPreserveWitness{
		Site:     CallSiteWitness{Source: "CALL CHARACTER", Command: "CALL", Target: "CHARACTER"},
		Fact:     "$ARRAY:USER_C:0",
		Token:    token,
		Revision: token.SourceRevision(),
	}
	if VerifyRuntimeFactCallPreservation(witness) {
		t.Fatal("character effect preserved an unbound array fact")
	}
}

func TestRuntimeFactLineagePreservesExactCallFact(t *testing.T) {
	token := preservationTokens(t)["safe"]
	witness := RuntimeFactLineageWitness{CFG: CFGCertificate{Nodes: []Node{{Source: runtimeFactValueOne}, {Source: "CALL SAFE"}, {Source: runtimeFactCheckOne}}}, Node: 2, Fact: "VALUE", Value: Constant(1), Transitions: []RuntimeFactTransition{runtimeFactAssignment(0, runtimeFactValueOne, Constant(1), Unknown()), {Node: 1, PreserveCall: &RuntimeFactCallPreserveWitness{Site: CallSiteWitness{Source: "CALL SAFE", Command: "CALL", Target: "SAFE"}, Fact: "VALUE", Token: token, Revision: token.SourceRevision()}}}}
	if !VerifyRuntimeFactLineage(witness) {
		t.Fatal("exact preserving call was rejected")
	}
	witness.Transitions[1].PreserveCall.Site.Target = "OTHER"
	if VerifyRuntimeFactLineage(witness) {
		t.Fatal("forged preserving call was accepted")
	}
}

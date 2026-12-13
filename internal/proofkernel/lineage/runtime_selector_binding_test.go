package lineage

import "testing"

func selectorBindingCFG(sources ...string) CFGCertificate {
	nodes := make([]Node, len(sources))
	for index, source := range sources {
		nodes[index] = Node{Source: source}
	}
	return CFGCertificate{Nodes: nodes}
}

func selectorBindingWitness(t *testing.T, sources ...string) RuntimeSelectorBindingWitness {
	t.Helper()
	cfg := selectorBindingCFG(sources...)
	return RuntimeSelectorBindingWitness{
		CFG: cfg, UseNode: 1, Fact: "$ARRAY:CFLAG:0:0", Selector: "TARGET", SelectorValue: Constant(0),
		SourceDigest: RuntimeSourceDigest(cfg),
		SelectorLineage: RuntimeFactLineageWitness{
			CFG: cfg, Node: 1, Fact: "TARGET", Value: Constant(0),
			Transitions: []RuntimeFactTransition{{Node: 0, Witness: RuntimeFactWitness{
				Kind: RuntimeFactDirectAssignment, Source: "TARGET = 0", Fact: "TARGET", Target: "TARGET",
				Value: Constant(0), Declarations: []MutationDeclaration{{Name: "TARGET", Source: "#DIM TARGET"}},
			}}},
		},
	}
}

func TestRuntimeSelectorBindingAuthenticatesVariableCharacterSelector(t *testing.T) {
	witness := selectorBindingWitness(t, "TARGET = 0", "IF CFLAG:TARGET:0 != 2")
	if !VerifyRuntimeSelectorBinding(witness) {
		t.Fatalf("variable selector was not certified: %#v", DiagnoseRuntimeSelectorBinding(witness))
	}
	witness.Fact = "$ARRAY:CFLAG:0"
	if !VerifyRuntimeSelectorBinding(witness) {
		t.Fatalf("implicit selector alias was not certified: %#v", DiagnoseRuntimeSelectorBinding(witness))
	}
}

func TestRuntimeSelectorBindingRejectsUntrustedOrMismatchedEvidence(t *testing.T) {
	valid := selectorBindingWitness(t, "TARGET = 0", "IF CFLAG:TARGET:0 != 2")
	for name, mutate := range map[string]func(*RuntimeSelectorBindingWitness){
		"digest":       func(w *RuntimeSelectorBindingWitness) { w.SourceDigest = "forged" },
		"use node":     func(w *RuntimeSelectorBindingWitness) { w.UseNode = 0 },
		"lineage node": func(w *RuntimeSelectorBindingWitness) { w.SelectorLineage.Node = 0 },
		"lineage value": func(w *RuntimeSelectorBindingWitness) {
			w.SelectorValue = Constant(1)
		},
		"static selector": func(w *RuntimeSelectorBindingWitness) {
			w.CFG.Nodes[1].Source = "IF CFLAG:1:0 != 2"
			w.SourceDigest = RuntimeSourceDigest(w.CFG)
			w.SelectorLineage.CFG = w.CFG
		},
		"dynamic element": func(w *RuntimeSelectorBindingWitness) {
			w.CFG.Nodes[1].Source = "IF CFLAG:TARGET:INDEX != 2"
			w.SourceDigest = RuntimeSourceDigest(w.CFG)
			w.SelectorLineage.CFG = w.CFG
		},
		"selector mutation": func(w *RuntimeSelectorBindingWitness) {
			w.CFG = selectorBindingCFG("TARGET = 0", "TARGET = 1", "IF CFLAG:TARGET:0 != 2")
			w.UseNode = 2
			w.SourceDigest = RuntimeSourceDigest(w.CFG)
			w.SelectorLineage.CFG = w.CFG
			w.SelectorLineage.Node = 2
			w.SelectorLineage.Transitions = append(w.SelectorLineage.Transitions,
				RuntimeFactTransition{Node: 1, Witness: RuntimeFactWitness{
					Kind: RuntimeFactDirectAssignment, Source: "TARGET = 1", Fact: "TARGET", Target: "TARGET",
					Value: Constant(1), Previous: Constant(0), Declarations: []MutationDeclaration{{Name: "TARGET", Source: "#DIM TARGET"}},
				}},
			)
		},
	} {
		t.Run(name, func(t *testing.T) {
			witness := valid
			witness.CFG.Nodes = append([]Node(nil), valid.CFG.Nodes...)
			witness.SelectorLineage.CFG.Nodes = append([]Node(nil), valid.SelectorLineage.CFG.Nodes...)
			witness.SelectorLineage.Transitions = append([]RuntimeFactTransition(nil), valid.SelectorLineage.Transitions...)
			mutate(&witness)
			if VerifyRuntimeSelectorBinding(witness) {
				t.Fatalf("forged selector evidence was accepted: %#v", witness)
			}
		})
	}
}

func TestCharacterObservationBindsCurrentSourceSelector(t *testing.T) {
	binding := selectorBindingWitness(t, "TARGET = 0", "IF CFLAG:TARGET:0 != 2")
	w := RuntimeStatementPreservationWitness{Source: binding.CFG.Nodes[1].Source, Fact: binding.Fact,
		SourceNode: 1, SourceDigest: binding.SourceDigest, Selector: &binding}
	if !VerifyCharacterObservation(w) {
		t.Fatal("valid selector observation rejected")
	}
	for name, mutate := range map[string]func(*RuntimeStatementPreservationWitness){
		"missing":              func(w *RuntimeStatementPreservationWitness) { w.Selector = nil },
		"wrong fact":           func(w *RuntimeStatementPreservationWitness) { w.Fact = "$ARRAY:CFLAG:1:0" },
		"wrong node":           func(w *RuntimeStatementPreservationWitness) { w.SourceNode = 0 },
		"wrong digest":         func(w *RuntimeStatementPreservationWitness) { w.SourceDigest = "stale" },
		"different expression": func(w *RuntimeStatementPreservationWitness) { w.Source = "IF CFLAG:TARGET:1 != 2" },
		"dynamic selector":     func(w *RuntimeStatementPreservationWitness) { w.Source = "IF CFLAG:(TARGET+1):0 != 2" },
	} {
		changed := w
		mutate(&changed)
		if VerifyCharacterObservation(changed) {
			t.Fatalf("accepted %s", name)
		}
	}
}

func TestCharacterSelectorRejectsMixedAndDynamicSource(t *testing.T) {
	for _, source := range []string{
		"IF CFLAG:TARGET:0 + CFLAG:ARG:0",
		"CFLAG:TARGET:0 = CFLAG:ARG:0",
		"IF CFLAG:(TARGET+1):0",
		"IF CFLAG:UNKNOWN:0",
		"IF CFLAG:TARGET:0:1",
	} {
		_, _, valid := RuntimeCharacterVariableSelector(source)
		if valid {
			t.Fatalf("ambiguous selector source accepted: %s", source)
		}
	}
	if selector, found, valid := RuntimeCharacterVariableSelector("IF ABS(CFLAG:TARGET:0)"); !found || !valid || selector != "TARGET" {
		t.Fatal("nested selector read was missed")
	}
}

func TestRuntimeSelectorBindingSupportsARG(t *testing.T) {
	witness := selectorBindingWitness(t, "ARG = 0", "IF CFLAG:ARG:0 != 2")
	witness.Selector = "ARG"
	witness.SelectorLineage.Fact = "ARG"
	witness.SelectorLineage.Transitions[0].Witness = RuntimeFactWitness{
		Kind: RuntimeFactDirectAssignment, Source: "ARG = 0", Fact: "ARG", Target: "ARG", Value: Constant(0),
		Declarations: []MutationDeclaration{{Name: "ARG", Source: "#DIM ARG"}},
	}
	if !VerifyRuntimeSelectorBinding(witness) {
		t.Fatalf("ARG selector was not certified: %#v", DiagnoseRuntimeSelectorBinding(witness))
	}
}

func TestRuntimeSelectorBindingARGRequiresEqualTargetLineage(t *testing.T) {
	cfg := selectorBindingCFG("ARG = 0", "TARGET = 0", "IF CFLAG:ARG:0 != 2")
	declarations := []MutationDeclaration{{Name: "ARG", Source: "#DIM ARG"}, {Name: "TARGET", Source: "#DIM TARGET"}}
	arg := RuntimeFactLineageWitness{CFG: cfg, Node: 2, Fact: "ARG", Value: Constant(0), Transitions: []RuntimeFactTransition{
		{Node: 0, Witness: RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: "ARG = 0", Fact: "ARG", Target: "ARG", Value: Constant(0), Declarations: declarations}},
		{Node: 1, PreserveMutation: &RuntimeFactMutationPreserveWitness{Source: "TARGET = 0", Fact: "ARG", Target: "TARGET", Declarations: declarations}},
	}}
	target := RuntimeFactLineageWitness{CFG: cfg, Node: 2, Fact: "TARGET", Value: Constant(0), Transitions: []RuntimeFactTransition{
		{Node: 0, PreserveMutation: &RuntimeFactMutationPreserveWitness{Source: "ARG = 0", Fact: "TARGET", Target: "ARG", Declarations: declarations}},
		{Node: 1, Witness: RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: "TARGET = 0", Fact: "TARGET", Target: "TARGET", Value: Constant(0), Declarations: declarations}},
	}}
	witness := RuntimeSelectorBindingWitness{CFG: cfg, UseNode: 2, Fact: "$ARRAY:CFLAG:0", Selector: "ARG", SelectorValue: Constant(0), SelectorLineage: arg, TargetLineage: &target, SourceDigest: RuntimeSourceDigest(cfg)}
	if !VerifyRuntimeSelectorBinding(witness) {
		t.Fatalf("equal ARG/TARGET selector was rejected: %#v", DiagnoseRuntimeSelectorBinding(witness))
	}
	witness.TargetLineage = nil
	if VerifyRuntimeSelectorBinding(witness) {
		t.Fatal("ARG selector was accepted without TARGET equality proof")
	}
	wrong := target
	wrong.Value = Constant(1)
	witness.TargetLineage = &wrong
	if VerifyRuntimeSelectorBinding(witness) {
		t.Fatal("mismatched TARGET selector was accepted")
	}
}

func TestRuntimeSelectorBindingLiteralRequiresTargetLineage(t *testing.T) {
	witness := selectorBindingWitness(t, "TARGET = 0", "IF CFLAG:0:0 != 2")
	witness.Fact = "$ARRAY:CFLAG:0"
	if !VerifyRuntimeSelectorBinding(witness) {
		t.Fatalf("literal selector alias was rejected: %#v", DiagnoseRuntimeSelectorBinding(witness))
	}
	witness.SelectorValue = Constant(1)
	if VerifyRuntimeSelectorBinding(witness) {
		t.Fatal("mismatched literal selector was accepted")
	}
}

func TestRuntimeSelectorBindingRejectsNonCanonicalOrWrongRankFactAliases(t *testing.T) {
	valid := selectorBindingWitness(t, "TARGET = 0", "IF CFLAG:TARGET:0 != 2")
	for _, fact := range []string{
		"$ARRAY:CFLAG:",
		"$ARRAY:CFLAG:00",
		"$ARRAY:CFLAG:0:00",
		"$ARRAY:CFLAG:0:0:0",
		"$ARRAY:CFLAG:0:-1",
		"$ARRAY:UNKNOWN:0",
	} {
		valid.Fact = fact
		if VerifyRuntimeSelectorBinding(valid) {
			t.Fatalf("malformed character fact was accepted: %q", fact)
		}
	}
}

func TestImplicitCharacterBindingRequiresDefaultSelectorAndRank(t *testing.T) {
	valid := selectorBindingWitness(t, "TARGET = 0", "IF CFLAG:TARGET:0 != 2")
	if !VerifyRuntimeSelectorBinding(valid) {
		t.Fatal("explicit selector baseline was rejected")
	}
	for _, test := range []struct{ source, selector, fact string }{
		{"CFLAG:0", "ARG", "$ARRAY:CFLAG:0:0"},
		{"CDFLAG:0:0", "TARGET", "$ARRAY:CDFLAG:0:0:0"},
	} {
		if !withSourceExpression(test.source, func(expression summaryExprRef) bool {
			found := false
			if runtimeSelectorBindingExpression(expression, test.selector, 0, test.fact, &found) && found {
				t.Fatalf("unsupported omitted selector accepted: %+v", test)
			}
			return true
		}) {
			t.Fatalf("selector expression did not parse: %q", test.source)
		}
	}
}

func TestRuntimeSelectorBindingPreservesExplicitAndImplicitSuffixes(t *testing.T) {
	for _, source := range []string{"IF CFLAG:TARGET:0 != 2", "IF CFLAG:0:0 != 2", "IF CFLAG:0 != 2"} {
		valid := selectorBindingWitness(t, "TARGET = 0", source)
		for _, fact := range []string{"$ARRAY:CFLAG:0", "$ARRAY:CFLAG:0:0"} {
			valid.Fact = fact
			if !VerifyRuntimeSelectorBinding(valid) {
				t.Fatalf("equivalent character fact was rejected for %q: %q (%#v)", source, fact, DiagnoseRuntimeSelectorBinding(valid))
			}
		}
	}
	valid := selectorBindingWitness(t, "TARGET = 0", "IF CFLAG:TARGET:0 != 2")
	valid.Fact = "$ARRAY:CFLAG:1"
	if VerifyRuntimeSelectorBinding(valid) {
		t.Fatal("different implicit character slot was accepted")
	}
}

func TestLiteralCharacterObservationBindsOuterSource(t *testing.T) {
	selector := selectorBindingWitness(t, "TARGET = 0", "IF CFLAG:0:0 != 2")
	selector.Fact = "$ARRAY:CFLAG:0"
	witness := RuntimeStatementPreservationWitness{
		Source: selector.CFG.Nodes[selector.UseNode].Source, Fact: selector.Fact,
		Selector: &selector, SourceNode: selector.UseNode, SourceDigest: selector.SourceDigest,
	}
	if !VerifyCharacterObservation(witness) {
		t.Fatal("source-bound literal observation rejected")
	}
	for _, mutate := range []func(*RuntimeStatementPreservationWitness){
		func(w *RuntimeStatementPreservationWitness) { w.SourceNode = 0 },
		func(w *RuntimeStatementPreservationWitness) { w.SourceDigest = "" },
		func(w *RuntimeStatementPreservationWitness) { w.Fact = "$ARRAY:CFLAG:1" },
	} {
		changed := witness
		mutate(&changed)
		if VerifyCharacterObservation(changed) {
			t.Fatal("literal observation accepted a foreign source binding")
		}
	}
}

func TestImplicitObservationOfExplicitFactRequiresTargetEvidence(t *testing.T) {
	selector := selectorBindingWitness(t, "TARGET = 0", "IF CFLAG:0 != 2")
	witness := RuntimeStatementPreservationWitness{
		Source: selector.CFG.Nodes[selector.UseNode].Source, Fact: selector.Fact,
		SourceNode: selector.UseNode, SourceDigest: selector.SourceDigest,
	}
	if VerifyCharacterObservation(witness) {
		t.Fatal("physical character fact authenticated an implicit read without TARGET")
	}
	witness.Selector = &selector
	if !VerifyCharacterObservation(witness) {
		t.Fatal("independently bound implicit read was rejected")
	}
}

package lineage

import "testing"

func TestRuntimeFactEdgeRefinementKeepsSIFBodyOrigin(t *testing.T) {
	witness := RuntimeFactLineageWitness{
		CFG: CFGCertificate{Nodes: []Node{
			{Source: "VALUE = -10"},
			{Source: "SIF VALUE <= 0"},
			{Source: "VALUE = 0"},
			{Source: "IF VALUE <= 24"},
		}},
		Node: 3, Fact: "VALUE", Value: Constant(0),
		Transitions: []RuntimeFactTransition{
			{Node: 0, Witness: RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: "VALUE = -10", Fact: "VALUE", Target: "VALUE", Value: Constant(-10), Declarations: runtimeFactLineageDeclaration()}},
			runtimeFactPreserve(1),
			{Node: 2, Witness: RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: "VALUE = 0", Fact: "VALUE", Target: "VALUE", Value: Constant(0), Declarations: runtimeFactLineageDeclaration()}},
			runtimeFactPreserve(3),
		},
	}
	if !VerifyRuntimeFactLineage(witness) {
		t.Fatalf("source-refined SIF body origin was rejected: %#v", DiagnoseRuntimeFactLineage(witness))
	}
	trace, ok := TraceRuntimeFactLineage(witness)
	if !ok || len(trace.RefinedEdges) != 1 || trace.RefinedEdges[0].Source != "SIF VALUE <= 0" {
		t.Fatalf("missing source-bound refinement provenance: %#v", trace)
	}
}

func TestRuntimeFactEdgeRefinementKeepsGuardedFalsePath(t *testing.T) {
	witness := RuntimeFactLineageWitness{
		CFG: CFGCertificate{Nodes: []Node{
			{Source: "VALUE = 0"},
			{Source: "IF VALUE >= 9"},
			{Source: "GOTO DONE"},
			{Source: "ENDIF"},
			{Source: "IF VALUE >= 0"},
			{Source: "$DONE"},
		}},
		Node: 4, Fact: "VALUE", Value: Constant(0),
		Transitions: []RuntimeFactTransition{
			{Node: 0, Witness: RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: "VALUE = 0", Fact: "VALUE", Target: "VALUE", Value: Constant(0), Declarations: runtimeFactLineageDeclaration()}},
			runtimeFactPreserve(1),
			runtimeFactPreserve(2),
			runtimeFactPreserve(3),
			runtimeFactPreserve(4),
			runtimeFactPreserve(5),
		},
	}
	if !VerifyRuntimeFactLineage(witness) {
		t.Fatalf("source-refined guarded false path was rejected: %#v", DiagnoseRuntimeFactLineage(witness))
	}
}

func TestRuntimeFactEdgeRefinementLeavesUnknownConditionUnrefined(t *testing.T) {
	known, canTrue, canFalse := runtimeFactConditionOutcome("IF FLAG", "VALUE", Constant(0))
	if known || !canTrue || !canFalse {
		t.Fatalf("unknown condition outcome = %v, %v, %v", known, canTrue, canFalse)
	}
}

func TestRuntimeFactEdgeRefinementHonorsExactVariablePolicy(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}
	if known, _, _ := runtimeFactConditionOutcomeWithPolicy("IF VALUE >= 1", "value", Constant(2), policy); known {
		t.Fatal("exact-name refinement folded a mismatched variable")
	}
	if known, canTrue, canFalse := runtimeFactConditionOutcomeWithPolicy("IF VALUE >= 1", "VALUE", Constant(2), policy); !known || !canTrue || canFalse {
		t.Fatalf("exact-name refinement rejected a matching variable: %v, %v, %v", known, canTrue, canFalse)
	}
}

func TestRuntimeFactEdgeRefinementRejectsForgedCandidate(t *testing.T) {
	witness := RuntimeFactLineageWitness{
		CFG: CFGCertificate{Nodes: []Node{
			{Source: "VALUE = 0"},
			{Source: "IF VALUE >= 1"},
			{Source: "VALUE = 1"},
			{Source: "ENDIF"},
		}},
		Node: 3, Fact: "VALUE", Value: Constant(1),
		Transitions: []RuntimeFactTransition{
			{Node: 0, Witness: RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: "VALUE = 0", Fact: "VALUE", Target: "VALUE", Value: Constant(1), Declarations: runtimeFactLineageDeclaration()}},
			runtimeFactPreserve(1),
			{Node: 2, Witness: RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: "VALUE = 1", Fact: "VALUE", Target: "VALUE", Value: Constant(1), Declarations: runtimeFactLineageDeclaration()}},
			runtimeFactPreserve(3),
		},
	}
	certificate := runtimeFactConservativeCFG(witness.CFG)
	transitions, _, ok := runtimeFactTransitions(witness)
	if !ok {
		t.Fatal("test transition setup was rejected")
	}
	compiled := Compile(certificate)
	verifier := runtimeFactLineageVerifier{compiled: compiled, nodes: certificate.Nodes, reachable: compiled.Reachable(nil), transitions: transitions, fact: "VALUE"}
	if refined := refineRuntimeFactEdges(&verifier, "VALUE"); refined.changed {
		t.Fatal("forged candidate acquired a refined topology")
	}
	if VerifyRuntimeFactLineage(witness) {
		t.Fatal("forged assignment certified the final fact")
	}
	if !runtimeFactEdgePresent(compiled, 1, 2) || !runtimeFactEdgePresent(compiled, 1, 3) {
		t.Fatal("forged candidate pruned an unverified branch")
	}
}

func TestRuntimeFactComparisonExhaustive(t *testing.T) {
	for _, operator := range []string{"==", "!=", "<", "<=", ">", ">="} {
		for minimum := -3; minimum <= 3; minimum++ {
			for maximum := minimum; maximum <= 3; maximum++ {
				for literal := -3; literal <= 3; literal++ {
					var wantTrue, wantFalse bool
					for value := minimum; value <= maximum; value++ {
						result := false
						switch operator {
						case "==":
							result = value == literal
						case "!=":
							result = value != literal
						case "<":
							result = value < literal
						case "<=":
							result = value <= literal
						case ">":
							result = value > literal
						case ">=":
							result = value >= literal
						}
						wantTrue, wantFalse = wantTrue || result, wantFalse || !result
					}
					if got := runtimeFactComparisonCanBeTrue(operator, minimum, maximum, literal); got != wantTrue {
						t.Fatalf("%d..%d %s %d: %v, want %v", minimum, maximum, operator, literal, got, wantTrue)
					}
					if got := runtimeFactComparisonCanBeTrue(invertRuntimeFactComparison(operator), minimum, maximum, literal); got != wantFalse {
						t.Fatalf("complement differs for %s", operator)
					}
				}
			}
		}
	}
}

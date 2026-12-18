package lineage

import (
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"testing"
)

func counterLineageWitness(body ...string) ForCounterLineageWitness {
	nodes := make([]Node, 0, len(body)+2)
	nodes = append(nodes, Node{Source: "FOR USER_I, 2501, 3999"})
	for _, source := range body {
		nodes = append(nodes, Node{Source: source})
	}
	nodes = append(nodes, Node{Source: "NEXT"})
	witness := ForCounterLineageWitness{
		ForRangeLineageWitness: ForRangeLineageWitness{
			Header: "FOR USER_I, 2501, 3999", Next: "NEXT", Counter: "USER_I",
			CFG: CFGCertificate{Nodes: nodes}, HeaderNode: 0, NextNode: len(nodes) - 1, UseNode: 1,
			Start: forLineageLiteral(2501), End: forLineageLiteral(3999), Step: forLineageLiteral(1),
			Value: Interval(2501, 3998), Body: make([]ForRangeLineageStatement, len(body)),
		},
		Declaration: MutationDeclaration{Name: "USER_I", Source: "#DIM DYNAMIC USER_I"},
		Scope:       []string{"#DIM DYNAMIC USER_I", "FOR USER_I, 2501, 3999"}, ScopeDeclaration: 0, ScopeHeader: 1,
	}
	for i, source := range body {
		witness.Body[i].Source = source
		witness.Scope = append(witness.Scope, source)
	}
	witness.Scope = append(witness.Scope, "NEXT")
	return witness
}

func TestForCounterLineageRequiresDynamicLocalDeclaration(t *testing.T) {
	witness := counterLineageWitness("PRINTL live")
	if !CertifiesForCounterLineage(witness) {
		t.Fatal("source-authenticated dynamic counter was rejected")
	}
	for _, declaration := range []string{"#DIM USER_I", "#DIM REF USER_I", "#DIM GLOBAL USER_I", "#DIM DYNAMIC USER_I, 1", "#DIMS DYNAMIC USER_I"} {
		witness.Declaration.Source = declaration
		witness.Scope[witness.ScopeDeclaration] = declaration
		if sourceForCounterDeclaration(witness.Declaration, witness.Counter, witness.CFG.NamePolicy) {
			t.Fatalf("invalid counter declaration parsed as dynamic local: %q", declaration)
		}
		if CertifiesForCounterLineage(witness) {
			t.Fatalf("invalid counter declaration accepted: %q", declaration)
		}
	}
	witness = counterLineageWitness("PRINTL live")
	witness.Header = "FOR J, 2501, 3999"
	if CertifiesForCounterLineage(witness) {
		t.Fatal("mutated FOR header was accepted")
	}
}

func TestCounterScopeAcceptsOnlyNonExecutableCFGPadding(t *testing.T) {
	witness := counterLineageWitness("PRINTL live")
	witness.CFG.Nodes = append(witness.CFG.Nodes, Node{Source: ""})
	if !CertifiesForCounterLineage(witness) {
		t.Fatal("empty function-exit sentinel rejected")
	}
	witness.CFG.Nodes[len(witness.CFG.Nodes)-1].Source = "REF ALIAS, USER_I"
	if CertifiesForCounterLineage(witness) {
		t.Fatal("executable statement omitted from scope was accepted")
	}
}

func TestForCounterLineageAllowsUnknownCallWithoutActuals(t *testing.T) {
	for _, source := range []string{"CALL UNKNOWN", "CALL UNKNOWN()", "TRYCALLFORM TARGET_{USER_I}"} {
		if !CertifiesForCounterLineage(counterLineageWitness(source)) {
			t.Fatalf("unknown no-actual call rejected: %q", source)
		}
	}
	for _, source := range []string{"CALL UNKNOWN(USER_I)", "CALL UNKNOWN(USER_I:0)", "CALL UNKNOWN(REF_ALIAS)", "CALLFORM TARGET_{SETVAR(\"USER_I\", 1)}", "CALLFORM TARGET_%USER_I%", "CALLFORM TARGET:USER_I", "CALLFORM TARGET_{USER_I:0}", "CALLFORM TARGET_{USER_I+1}", "PRINTFORM {UNKNOWN()}"} {
		if CertifiesForCounterLineage(counterLineageWitness(source)) {
			t.Fatalf("counter escape accepted: %q", source)
		}
	}
}

func TestForCounterLineageRejectsRefAliasesBeforeAndInsideLoop(t *testing.T) {
	assignment := counterLineageWitness("SIF USER_I < 0")
	assignment.Scope = append(assignment.Scope[:1], append([]string{"USER_I = 0"}, assignment.Scope[1:]...)...)
	assignment.ScopeHeader++
	assignment.CFG.Nodes = append([]Node{{Source: "USER_I = 0"}}, assignment.CFG.Nodes...)
	assignment.HeaderNode++
	assignment.NextNode++
	assignment.UseNode++
	if !sourceBoundForCounterRange(assignment) {
		t.Fatal("harmless pre-loop counter assignment was rejected")
	}

	witness := counterLineageWitness("#DIM REF ALIAS", "ALIAS = USER_I")
	if CertifiesForCounterLineage(witness) {
		t.Fatal("REF alias declared inside counter body was accepted")
	}

	prefix := counterLineageWitness("SIF USER_I < 0")
	prefix.Scope = append(prefix.Scope[:1], append([]string{"#DIM REF ALIAS"}, prefix.Scope[1:]...)...)
	prefix.ScopeHeader++
	prefix.CFG.Nodes = append([]Node{{Source: "#DIM REF ALIAS"}}, prefix.CFG.Nodes...)
	prefix.HeaderNode++
	prefix.NextNode++
	prefix.UseNode++
	if !sourceCounterScopeMatchesCFG(prefix) {
		t.Fatal("pre-loop REF fixture did not match its CFG")
	}
	if sourceBoundForCounterRange(prefix) {
		t.Fatal("REF alias declared before counter loop was accepted")
	}
	call := counterLineageWitness("SIF USER_I < 0")
	call.Scope = append(call.Scope[:1], append([]string{"CALL UNKNOWN(USER_I)"}, call.Scope[1:]...)...)
	call.ScopeHeader++
	call.CFG.Nodes = append([]Node{{Source: "CALL UNKNOWN(USER_I)"}}, call.CFG.Nodes...)
	call.HeaderNode++
	call.NextNode++
	call.UseNode++
	if sourceBoundForCounterRange(call) {
		t.Fatal("pre-loop REF actual escape was accepted")
	}
	duplicate := counterLineageWitness("SIF USER_I < 0")
	duplicate.Scope = append(duplicate.Scope, "#DIM USER_I")
	if sourceBoundForCounterRange(duplicate) {
		t.Fatal("same-name non-DYNAMIC declaration was accepted")
	}
}

func TestCounterScopeRejectsHiddenRefEscapes(t *testing.T) {
	for _, source := range []string{`VALUE = HOLD(USER_I)`, `PRINTFORM {HOLD(USER_I)}`, `VALUE = @"{HOLD(USER_I)}"`, "#DIM REF ALIAS", "REF ALIAS, USER_I"} {
		if !sourceCounterScopeEscapes(source, "USER_I") {
			t.Fatalf("possible REF escape was ignored: %s", source)
		}
	}
	for _, source := range []string{"USER_I = 0", "CALL UNKNOWN", "TRYCALLFORM SKILL_{USER_I}", "TRYCALLFORM SKILL_{OTHER}", "PRINTL HOLD(USER_I)", "PRINTFORM {ABS(1)}", "SIF (USER_I < 0)", "@MAIN(USER_I)"} {
		if sourceCounterScopeEscapes(source, "USER_I") {
			t.Fatalf("non-escaping source was rejected: %s", source)
		}
	}
}

func TestCounterScopeUsesFunctionPolicyAndShadowAuthority(t *testing.T) {
	fold := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	exact := NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}
	for _, test := range []struct {
		name   string
		policy NamePolicy
		source string
		want   bool
	}{
		{name: "fold builtin", policy: fold, source: "IF abs(1)", want: false},
		{name: "exact lowercase is unknown", policy: exact, source: "IF abs(1)", want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := sourceCounterScopeEscapesWithContext(test.source, "USER_I", test.policy, nil, false); got != test.want {
				t.Fatalf("escape = %t, want %t", got, test.want)
			}
		})
	}
	catalog := proofsource.CompileDeclarations(declarationCatalogReader{
		paths: []string{"MAIN.ERB"}, files: [][]proofsource.Line{{
			{ID: 1, Text: "@MAIN", Active: true},
			{ID: 2, Text: "@ABS(ARG)", Active: true},
			{ID: 3, Text: "#FUNCTION", Active: true},
		}},
	}, exact)
	t.Cleanup(catalog.Release)
	authority, ok := catalog.IssueFunctionShadowAuthority()
	if !ok {
		t.Fatal("missing shadow authority")
	}
	if sourceCounterScopeEscapesWithContext("IF ABS(1)", "USER_I", exact, nil, false) {
		t.Fatal("unshadowed exact builtin was rejected")
	}
	if !sourceCounterScopeEscapesWithContext("IF ABS(1)", "USER_I", exact, &authority, true) {
		t.Fatal("shadowed exact builtin was treated as preserving")
	}
}

func TestForCounterLineageRequiresCompleteBodyAndBackedgeSafeControl(t *testing.T) {
	witness := counterLineageWitness("SIF USER_I > 2100 && USER_I < 2500", "CONTINUE", "SIF USER_I < 0", "TRYCALLFORM TARGET_{USER_I}", "CATCH", "ENDCATCH")
	if !CertifiesForCounterLineage(witness) {
		t.Fatal("complete CONTINUE/CATCH body was rejected")
	}
	if _, ok := TraceForCounterLineage(witness, witness.HeaderNode); !ok {
		t.Fatal("CONTINUE backedge was not source-authenticated")
	}
	witness = counterLineageWitness("SIF USER_I > 2100 && USER_I < 2500", "CONTINUE")
	witness.Body = witness.Body[:1]
	if CertifiesForCounterLineage(witness) {
		t.Fatal("body prefix was accepted")
	}
}

func TestForCounterLineageRejectsZeroStepAndOverflow(t *testing.T) {
	witness := counterLineageWitness("PRINTL live")
	witness.Header = "FOR USER_I, 2501, 3999, 0"
	witness.CFG.Nodes[witness.HeaderNode].Source = witness.Header
	witness.Scope[witness.ScopeHeader] = witness.Header
	witness.Step = forLineageLiteral(0)
	if !sourceBoundForCounterRange(witness) {
		t.Fatal("zero-step fixture was not source-bound")
	}
	if CertifiesForCounterLineage(witness) {
		t.Fatal("zero counter step was accepted")
	}

	witness = counterLineageWitness("PRINTL live")
	witness.Header = "FOR USER_I, 9223372036854775806, 9223372036854775807, 2"
	witness.CFG.Nodes[witness.HeaderNode].Source = witness.Header
	witness.Scope[witness.ScopeHeader] = witness.Header
	witness.Start = forLineageLiteral(int(^uint(0)>>1) - 1)
	witness.End = forLineageLiteral(int(^uint(0) >> 1))
	witness.Step = forLineageLiteral(2)
	witness.Value = Constant(int(^uint(0)>>1) - 1)
	if !sourceBoundForCounterRange(witness) {
		t.Fatal("overflow fixture was not source-bound")
	}
	if CertifiesForCounterLineage(witness) {
		t.Fatal("overflowing counter increment was accepted")
	}
}

func TestTraceForCounterLineageRejectsExternalEntry(t *testing.T) {
	witness := counterLineageWitness("$INNER", "SIF USER_I < 0")
	witness.CFG.Nodes = append([]Node{{Source: "GOTO INNER"}}, witness.CFG.Nodes...)
	witness.HeaderNode, witness.NextNode, witness.UseNode = 1, 4, 3
	if sourceBoundForRange(witness.ForRangeLineageWitness) {
		t.Fatal("external jump into counter body was accepted")
	}
}

func TestForCounterLineageRejectsIncompleteFunctionScope(t *testing.T) {
	witness := counterLineageWitness("SIF USER_I < 0")
	witness.Scope = witness.Scope[:len(witness.Scope)-1]
	if sourceBoundForCounterRange(witness) {
		t.Fatal("function scope omission was accepted")
	}
}

func TestForCounterLineageRejectsCompoundWrites(t *testing.T) {
	for _, source := range []string{
		"USER_I *= 2", "USER_I /= 2", "USER_I %= 2",
		"USER_I &= 1", "USER_I |= 1", "USER_I ^= 1",
		"USER_I <<= 1", "USER_I >>= 1", "++USER_I", "--USER_I",
		"USER_I:0 = 1", "USER_X = ++USER_I",
	} {
		if CertifiesForCounterLineage(counterLineageWitness(source)) {
			t.Errorf("counter mutation accepted: %q", source)
		}
	}
}

func TestForCounterSourceWriteDetection(t *testing.T) {
	for _, source := range []string{
		"USER_I *= 2", "USER_I /= 2", "USER_I %= 2",
		"USER_I &= 1", "USER_I |= 1", "USER_I ^= 1",
		"USER_I <<= 1", "USER_I >>= 1", "++USER_I", "--USER_I",
		"USER_I:0 = 1",
	} {
		if !sourceWritesCounter(source, "USER_I") {
			t.Errorf("counter mutation missed: %q", source)
		}
	}
}

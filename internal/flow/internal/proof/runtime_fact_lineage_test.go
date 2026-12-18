package proof

import (
	"crypto/sha256"
	"fmt"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"maps"
	"reflect"
	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestExactOrdinaryArrayFact(t *testing.T) {
	for _, test := range []struct {
		fact string
		want bool
	}{
		{"$ARRAY:TABLE:0", true}, {"$ARRAY:TABLE:0:2", true}, {"$ARRAY:TABLE", false},
		{"$ARRAY:TABLE:-1", false}, {"$ARRAY:TABLE:01", false}, {"$ARRAY:CFLAG:0", false},
		{"$ARRAY:TABLE:INDEX", false}, {"VALUE", false},
	} {
		if got := flowvalue.ExactOrdinaryArrayFact(test.fact); got != test.want {
			t.Errorf("ExactOrdinaryArrayFact(%q) = %v, want %v", test.fact, got, test.want)
		}
	}
}

func TestRuntimeFactLineageRejectsUnauthenticatedCalls(t *testing.T) {
	summary := certifiedRuntimeCallSummary("G", constant(2))
	static := cfgPrivateProofNode("CALL STOP")
	lineage, call := runtimeFactCallLineage(static, "G", constant(2), map[string]flowcall.Summary{"OTHER": summary}, map[flowir.Location][]flowcall.SummaryInvocation{
		static.Location(): {{Target: "OTHER"}},
	})
	if !call || lineage != runtimeFactCallRejects {
		t.Fatalf("forged static target = %v, %v", lineage, call)
	}

	form := typedFormCFGNode(t, "CALLFORM %TARGET%")
	resolved, ok := abstractFormCallReaderIn(
		form, floweval.MapStateView{Values: flowvalue.Env{"TARGET": flowvalue.StringConstant("STOP")}},
		testFormOwner, flowir.NewExprArena(), flowir.NewExprArena(),
	)
	if !ok {
		t.Fatal("FORM target was not resolved")
	}
	invocation := floweval.InvocationForExactCall(resolved, map[string]flowcall.Summary{"STOP": summary})
	resolved.FormSeed.Proof.Facts[0].Value = pkvalue.String("OTHER")
	lineage, call = runtimeFactCallLineage(form, "G", constant(2), map[string]flowcall.Summary{
		"STOP": summary,
	}, map[flowir.Location][]flowcall.SummaryInvocation{
		form.Location(): {invocation},
	})
	if !call || lineage != runtimeFactCallRejects {
		t.Fatalf("forged FORM target = %v, %v", lineage, call)
	}
}

func TestRuntimeFactLineageBuildsCertifiedCallTransition(t *testing.T) {
	node := cfgPrivateProofNode("CALL SET")
	post := certifiedRuntimeGlobalPostToken(t)
	summary := certifiedRuntimeCallSummary("G", constant(2))
	summary.PostTokens = []pksummary.SummaryPostToken{post}
	summary.SourceRevision = post.SourceRevision()
	verifier := runtimeFactLineageVerifier{
		nodes:       []flowcfg.Node{node},
		effects:     map[string]flowcall.Summary{"SET": summary},
		invocations: map[flowir.Location][]flowcall.SummaryInvocation{node.Location(): {{Target: "SET"}}},
	}
	transition, ok := verifier.RuntimeFactLineageTransition(0, node, "G")
	if !ok || transition.Call == nil || !pklineage.VerifyRuntimeFactCall(*transition.Call) {
		t.Fatalf("call transition = %#v, %v", transition, ok)
	}
	transition.Call.Value = pkvalue.Constant(3)
	if pklineage.VerifyRuntimeFactCall(*transition.Call) {
		t.Fatal("mutated flow call transition was accepted")
	}
}

func TestRuntimeFactLineageAuthenticatesCallActuals(t *testing.T) {
	summary := certifiedRuntimeCallSummary("G", constant(2))
	node := cfgPrivateProofNode("CALL SET_REF(X)")
	arena := flowir.NewExprArena()
	valid := flowcall.InvocationWithActuals("SET_REF", []string{"X"}, floweval.TypedActualsIn(arena, []string{"X"}), false, false)
	if !runtimeFactCertifiedCall(node, valid, summary) {
		t.Fatal("exact static actual was not authenticated")
	}
	forged := flowcall.InvocationWithActuals("SET_REF", []string{"Y"}, floweval.TypedActualsIn(arena, []string{"Y"}), false, false)
	if runtimeFactCertifiedCall(node, forged, summary) {
		t.Fatal("forged static actual was authenticated")
	}

	form := typedFormCFGNode(t, "CALLFORM %TARGET%(X)")
	current, ok := abstractFormCallReaderIn(
		form, floweval.MapStateView{Values: flowvalue.Env{"TARGET": flowvalue.StringConstant("STOP")}},
		testFormOwner, flowir.NewExprArena(), flowir.NewExprArena(),
	)
	if !ok {
		t.Fatal("FORM target was not resolved")
	}
	current.FormSeed.Proof = issueAuthorizedFormProof(t, form, current.Target, current.FormSeed.Proof.Facts)
	validForm := floweval.InvocationForExactCall(current, map[string]flowcall.Summary{"STOP": summary})
	if !runtimeFactCertifiedCall(form, validForm, summary) {
		t.Fatal("exact FORM actual was not authenticated")
	}
	forgedForm := validForm
	forgedForm.Actuals = floweval.TypedActualsIn(flowir.NewExprArena(), []string{"Y"})
	if runtimeFactCertifiedCall(form, forgedForm, summary) {
		t.Fatal("forged FORM actual was authenticated")
	}
}

func certifiedRuntimeGlobalPostToken(t *testing.T) pksummary.SummaryPostToken {
	t.Helper()
	declaration := "#DIM GLOBAL G"
	digest := sha256.Sum256([]byte(declaration))
	verified := pksummary.VerifySummaryClaims([]pksummary.SummaryFunction{{
		Name: "SET", Header: "@SET", CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "G = 2"}, {Source: "RETURN"}}},
		ClaimGlobalValues:  map[string]pkvalue.Value{"G": pkvalue.Constant(2)},
		GlobalDeclarations: []proofsource.GlobalDeclaration{{Identity: "global.erh:1", Source: declaration, SHA256: fmt.Sprintf("%x", digest)}},
	}}, nil)["SET"]
	for _, token := range verified.PostTokens {
		if token.CertifiesGlobal("SET", "G", pkvalue.Constant(2)) {
			return token
		}
	}
	t.Fatalf("missing certified global token: %#v", verified)
	return pksummary.SummaryPostToken{}
}

func certifiedRuntimeCallSummary(name string, value flowvalue.Value) flowcall.Summary {
	return flowcall.Summary{
		Globals: map[string]bool{name: true}, GlobalValues: map[string]flowvalue.Value{name: value},
		CertifiedPost: flowcall.PostValueCertification{Globals: map[string]bool{name: true}},
		MayReturn:     true, ReturnState: flowcall.FunctionReturnMay,
		Certified: flowcall.SummaryCertifiedWrites | flowcall.SummaryCertifiedMutationFootprint | flowcall.SummaryCertifiedControl | flowcall.SummaryCertifiedEffects | flowcall.SummaryCertifiedUnknownEffects,
	}
}

func TestLineageSourceCacheSharesOnlyFunctionSource(t *testing.T) {
	nodes := []flowcfg.Node{
		cfgPrivateProofNode("IF VALUE"),
		cfgPrivateProofNode("ENDIF"),
	}
	verifier := runtimeFactLineageVerifier{nodes: nodes, lineage: &runtimeLineageScratch{}}
	first, second := verifier.SourceNodes(), verifier.SourceNodes()
	if &first[0] != &second[0] {
		t.Fatal("function source cache was rebuilt")
	}
	want := append([]graph.Node(nil), first...)
	pksummary.Compile(graph.CFGCertificate{Nodes: first})
	if !reflect.DeepEqual(first, want) {
		t.Fatal("kernel compilation modified shared source nodes")
	}
	other := runtimeFactLineageVerifier{nodes: nodes, lineage: &runtimeLineageScratch{}}
	if &first[0] == &other.SourceNodes()[0] {
		t.Fatal("different functions shared lineage scratch")
	}
}

func TestConditionLineageTraceMatchesConsumedFactLeaf(t *testing.T) {
	operand := newOperandIR("TABLE:0 == 2")
	expression := flowir.ExprRef{Arena: operand.arena, ID: operand.expression}
	state := mapStateView{values: abstractEnv{"$ARRAY:TABLE:0": constant(2)}}
	trace := pklineage.RuntimeFactLineageTrace{Fact: "$ARRAY:TABLE:0", Value: pkvalue.Constant(2)}
	if !conditionLineageTracesMatch(expression, state, map[string]pklineage.RuntimeFactLineageTrace{trace.Fact: trace}) {
		t.Fatal("matching trace was rejected")
	}
	trace.Value = pkvalue.Constant(3)
	if conditionLineageTracesMatch(expression, state, map[string]pklineage.RuntimeFactLineageTrace{trace.Fact: trace}) {
		t.Fatal("mismatched trace value was accepted")
	}
	if conditionLineageTracesMatch(expression, state, map[string]pklineage.RuntimeFactLineageTrace{"OTHER": {Fact: "OTHER", Value: pkvalue.Constant(2)}}) {
		t.Fatal("unconsumed trace fact was accepted")
	}
}

func TestIncomingFactFailureReasonIsDeterministic(t *testing.T) {
	verifier := runtimeFactLineageVerifier{}
	state := mapStateView{values: abstractEnv{"Z": constant(1)}}
	for _, pending := range []map[string]bool{{"Z": true, "A": true}, {"A": true, "Z": true}} {
		verified, reason, traces, failure := verifier.VerifyIncomingFacts(0, state, pending, false)
		if verified || reason != flowreport.ProofLineageMissingFact || traces != nil || failure != nil {
			t.Fatalf("result = %v, %v, %#v, %#v", verified, reason, traces, failure)
		}
	}
}

func TestRuntimeFactArrayReferenceOverlap(t *testing.T) {
	const tableOne = "$ARRAY:TABLE:1"
	summary := flowcall.Summary{RefElements: map[int]map[string]bool{0: {":1": true}}}
	if !runtimeFactWholeReferenceOverlap(summary, "TABLE", 0, tableOne, false) ||
		!runtimeFactWholeReferenceOverlap(summary, "TABLE", 0, "TABLE", true) ||
		runtimeFactWholeReferenceOverlap(summary, "OTHER", 0, tableOne, true) {
		t.Fatal("whole REF overlap classification failed")
	}
	actual := model.ActualOperand{Name: "TABLE", Suffix: ":2", Kind: model.ActualElement, Exact: true}
	partial, exact := runtimeFactReferenceCallOverlap(summary, actual, 0, tableOne)
	other, _ := runtimeFactReferenceCallOverlap(summary, actual, 0, "$ARRAY:TABLE:2")
	// Without a declaration the extra selector may be the character index.
	explicit, _ := runtimeFactReferenceCallOverlap(summary, actual, 0, "$ARRAY:TABLE:2:1")
	if !exact || !partial || other || !explicit {
		t.Fatal("element REF overlap classification failed")
	}
}

func TestClearCertifiedElementReferencePostDependencies(t *testing.T) {
	summary := flowcall.Summary{
		RefWhole:         map[int]bool{0: true},
		RefValues:        map[int]flowvalue.Value{0: constant(2)},
		RefElementValues: map[int]map[string]flowvalue.Value{0: {":1": constant(3), ":2": unknown()}},
		CertifiedPost: flowcall.PostValueCertification{
			Refs:        map[int]bool{0: true},
			RefElements: map[int]map[string]bool{0: {":1": true, ":2": true}},
		},
	}
	pending := map[string]bool{
		"TABLE": true, "$ARRAY:TABLE:1": true,
		"$ARRAY:TABLE:2": true, "$ARRAY:OTHER:4": true,
	}
	actual := model.ActualOperand{Name: "TABLE", Suffix: ":4", Kind: model.ActualElement, Exact: true}
	clearCertifiedReferencePostDependency(pending, summary, actual, 0)
	if pending["TABLE"] || pending["$ARRAY:TABLE:1"] || !pending["$ARRAY:TABLE:2"] || !pending["$ARRAY:OTHER:4"] {
		t.Fatalf("pending = %#v", pending)
	}
	unchanged := maps.Clone(pending)
	actual.Exact = false
	clearCertifiedReferencePostDependency(pending, summary, actual, 0)
	if !maps.Equal(pending, unchanged) {
		t.Fatalf("inexact actual changed dependencies: %#v", pending)
	}
}

func TestVerifyIncomingForFact(t *testing.T) {
	nodes := []flowcfg.Node{
		cfgPrivateProofNode("FOR I, 0, 10"),
		cfgPrivateProofNode("PRINTL live"),
		cfgPrivateProofNode("IF I < 0"),
		cfgPrivateProofNode("ENDIF"),
		cfgPrivateProofNode("NEXT"),
	}
	value := flowvalue.Interval(0, 9)
	state := mapStateView{values: abstractEnv{"I": value}}
	if !(runtimeFactLineageVerifier{nodes: nodes}).VerifyIncomingForFact(2, state, "I") {
		t.Fatal("literal FOR range was not authenticated")
	}
}

func TestVerifyIncomingForFactRejectsUnsafeBody(t *testing.T) {
	for _, body := range []string{"I += 1", "VALUE = CALL()"} {
		nodes := []flowcfg.Node{
			cfgPrivateProofNode("FOR I, 0, 10"),
			cfgPrivateProofNode(body),
			cfgPrivateProofNode("IF I < 0"),
			cfgPrivateProofNode("ENDIF"),
			cfgPrivateProofNode("NEXT"),
		}
		value := flowvalue.Interval(0, 9)
		if (runtimeFactLineageVerifier{nodes: nodes}).VerifyIncomingForFact(2, mapStateView{values: abstractEnv{"I": value}}, "I") {
			t.Fatalf("unsafe FOR body %q was authenticated", body)
		}
	}
}

func TestForLineageRejectsMissingOrNestedBoundary(t *testing.T) {
	nodes := []flowcfg.Node{cfgPrivateProofNode("FOR I, 0, 10"), cfgPrivateProofNode("NEXT")}
	if _, ok := forLineageEnd(nodes[:1], 0); ok {
		t.Fatal("missing NEXT boundary accepted")
	}
	if _, ok := forLineageEnd([]flowcfg.Node{cfgPrivateProofNode("FOR I, 0, 10"), cfgPrivateProofNode("FOR J, 0, 2"), cfgPrivateProofNode("NEXT")}, 0); ok {
		t.Fatal("nested NEXT boundary accepted")
	}
	verifier := runtimeFactLineageVerifier{nodes: nodes}
	for _, state := range []flowstate.Reader{nil, mapStateView{values: abstractEnv{}}, mapStateView{values: abstractEnv{"I": constant(0)}}} {
		if verifier.VerifyIncomingForFact(1, state, "I") {
			t.Fatal("missing range fact invented")
		}
	}
}

func TestLineageTransitionCacheSkipsNestedVerification(t *testing.T) {
	scratch := &runtimeLineageScratch{}
	cached := scratch.fact("VALUE")
	cached.transitions = []pklineage.RuntimeFactTransition{{Node: 99, Preserve: true}}
	verifier := runtimeFactLineageVerifier{nodes: []flowcfg.Node{cfgPrivateProofNode("ENDIF")}, lineage: scratch, proof: &flowcertificate.SourceAuthorities{}}
	for _, test := range []struct {
		name               string
		withoutStringFacts bool
		breakSelectorGuard map[string]bool
	}{
		{name: "string facts", withoutStringFacts: true},
		{name: "selector", breakSelectorGuard: map[string]bool{"INDEX": true}},
	} {
		t.Run(test.name, func(t *testing.T) {
			nested := verifier
			nested.withoutStringFacts = test.withoutStringFacts
			nested.breakSelectorGuard = test.breakSelectorGuard
			got := nested.RuntimeFactLineageTransitions("VALUE")
			if len(got) != 1 || got[0].Node != 0 || !got[0].Preserve {
				t.Fatalf("nested transitions = %+v", got)
			}
			if cached.transitions[0].Node != 99 {
				t.Fatal("nested verification replaced the outer transition cache")
			}
		})
	}
	cached.transitions = nil
	got := verifier.RuntimeFactLineageTransitions("VALUE")
	if len(got) != 1 || got[0].Node != 0 || !got[0].Preserve {
		t.Fatalf("invalidated transitions = %+v", got)
	}
}

func TestArrayLineageTransitionCacheSkipsRecursiveFacts(t *testing.T) {
	const name = "$ARRAY:TABLE:0"
	scratch := &runtimeLineageScratch{activeFacts: map[string]bool{name: true, "OTHER": true}}
	cached := scratch.fact(name)
	cached.transitions = []pklineage.RuntimeFactTransition{{Node: 99, Preserve: true}}
	verifier := runtimeFactLineageVerifier{nodes: []flowcfg.Node{cfgPrivateProofNode("ENDIF")}, lineage: scratch, proof: &flowcertificate.SourceAuthorities{}}
	got := verifier.RuntimeFactLineageTransitions(name)
	if len(got) != 1 || got[0].Node != 0 || cached.transitions[0].Node != 99 {
		t.Fatalf("recursive transitions = %+v, cache = %+v", got, cached.transitions)
	}
	delete(scratch.activeFacts, "OTHER")
	got = verifier.RuntimeFactLineageTransitions(name)
	if len(got) != 1 || &got[0] != &cached.transitions[0] {
		t.Fatalf("top-level transitions = %+v, cache = %+v", got, cached.transitions)
	}
}

func TestLineageFactCacheRetainsRecentFacts(t *testing.T) {
	scratch := &runtimeLineageScratch{}
	first := scratch.fact("A")
	second := scratch.fact("B")
	scratch.fact("C")
	scratch.fact("D")
	if scratch.fact("A") != first || scratch.fact("B") != second {
		t.Fatal("repeated facts were not retained")
	}
	for _, name := range []string{"E", "F", "G", "H", "I"} {
		scratch.fact(name)
	}
	if scratch.fact("A") != first || scratch.fact("B") != second {
		t.Fatal("recent facts were evicted")
	}
	for i := range 40 {
		scratch.fact(fmt.Sprintf("OTHER%d", i))
	}
	if len(scratch.facts) != 32 {
		t.Fatalf("fact cache grew to %d entries", len(scratch.facts))
	}
	if scratch.fact("A") == first || scratch.fact("B") == second {
		t.Fatal("least recently used facts were retained")
	}
}

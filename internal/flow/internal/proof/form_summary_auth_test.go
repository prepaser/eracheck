package proof

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"

	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"

	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

const testFormOwner = "OWNER"

func TestExactFormSummaryWitnessAuthenticatesResolvedTarget(t *testing.T) {
	node := typedFormCFGNode(t, `CALLFORM %TARGET%`)
	state := flowvalue.Env{"TARGET": flowvalue.StringConstant("STOP")}
	current, ok := abstractFormCallReaderIn(
		node,
		floweval.MapStateView{Values: state},
		testFormOwner, flowir.NewExprArena(), flowir.NewExprArena(),
	)
	if !ok || current.Target != "STOP" || current.FormSeed == nil {
		t.Fatalf("resolved FORM call = %#v, %v", current, ok)
	}
	current.FormSeed.Proof = issueAuthorizedFormProof(t, node, current.Target, current.FormSeed.Proof.Facts)
	state["TARGET"] = flowvalue.StringConstant("OTHER")
	if !application.VerifyFormTargetProof(node.Operands(), current.Target, current.FormSeed.Proof) {
		t.Fatal("retained FORM certificate depends on mutable CFG state")
	}

}

func TestExistingFormTargetProofBindsSourceAndFacts(t *testing.T) {
	node := typedFormCFGNode(t, `CALLFORM %TARGET%`)
	current, ok := abstractFormCallReaderIn(node, floweval.MapStateView{Values: flowvalue.Env{"TARGET": flowvalue.StringConstant("STOP")}}, testFormOwner, flowir.NewExprArena(), flowir.NewExprArena())
	if !ok {
		t.Fatal("dynamic target was not resolved")
	}
	current.FormSeed.Proof = issueAuthorizedFormProof(t, node, current.Target, current.FormSeed.Proof.Facts)
	facts := append([]application.FormFact(nil), current.FormSeed.Proof.Facts...)
	verifier := runtimeFactLineageVerifier{
		proof: &flowcertificate.SourceAuthorities{NamePolicy: flowcfg.CfgNodeIR(node).NamePolicy(), Profile: pkvalue.EngineCommon},
		nodes: []flowcfg.Node{node}, invocations: map[flowir.Location][]flowcall.SummaryInvocation{
			node.Location(): {{Target: current.Target, FormSeed: current.FormSeed}},
		},
	}
	batch := formProofBatch{verifier: &verifier}
	if batch.existing(0, "STOP", facts) == nil {
		t.Fatal("unchanged target proof was not reused")
	}
	facts[0].Value = pkvalue.String("OTHER")
	if batch.existing(0, "STOP", facts) != nil || batch.existing(0, "OTHER", current.FormSeed.Proof.Facts) != nil {
		t.Fatal("changed target or facts reused an earlier proof")
	}
	current.FormSeed.Proof.Facts[0].Value = pkvalue.String("OTHER")
	if batch.existing(0, "STOP", current.FormSeed.Proof.Facts) != nil {
		t.Fatal("mutated certificate was reused")
	}
}

func TestExactFormSummaryWitnessRejectsMutatedTargetCertificate(t *testing.T) {
	node := typedFormCFGNode(t, `CALLFORM %TARGET%`)
	current, ok := abstractFormCallReaderIn(
		node,
		floweval.MapStateView{Values: flowvalue.Env{"TARGET": flowvalue.StringConstant("STOP")}},
		testFormOwner, flowir.NewExprArena(), flowir.NewExprArena(),
	)
	if !ok {
		t.Fatal("dynamic FORM target was not resolved")
	}
	current.FormSeed.Proof = issueAuthorizedFormProof(t, node, current.Target, current.FormSeed.Proof.Facts)
	current.FormSeed.Proof.Facts[0].Value = pkvalue.String("OTHER")

	if application.VerifyFormTargetProof(node.Operands(), current.Target, current.FormSeed.Proof) {
		t.Fatal("mutated FORM certificate was accepted")
	}

}

func TestExactFormSummaryWitnessSupportsEveryCallVariant(t *testing.T) {
	for _, command := range []string{
		"CALLFORM", "CALLFORMF", "JUMPFORM", "TRYCALLFORM", "TRYCALLFORMF",
		"TRYCCALLFORM", "TRYCCALLFORMF", "TRYJUMPFORM", "TRYCJUMPFORM",
	} {
		t.Run(command, func(t *testing.T) {
			assertExactFormSummaryCall(t, command+" %USER_TARGET%", "STOP", flowvalue.Env{"USER_TARGET": flowvalue.StringConstant("STOP")})
			assertExactFormSummaryCall(t, command+" STOP_{TARGET}", "STOP_1", flowvalue.Env{"TARGET": flowvalue.Constant(1)})
		})
	}
}

func TestTypedFormCommandClassificationIsComplete(t *testing.T) {
	tests := map[string]struct {
		operation model.FormOperation
		optional  bool
	}{
		"CALLFORM": {model.FormOperationCall, false}, "CALLFORMF": {model.FormOperationCallF, false},
		"JUMPFORM": {model.FormOperationJump, false}, "TRYCALLFORM": {model.FormOperationCall, true},
		"TRYCALLFORMF": {model.FormOperationCallF, true}, "TRYCCALLFORM": {model.FormOperationCall, true},
		"TRYCCALLFORMF": {model.FormOperationCallF, true}, "TRYJUMPFORM": {model.FormOperationJump, true},
		"TRYCJUMPFORM": {model.FormOperationJump, true},
	}
	for command, want := range tests {
		operation, optional := flowir.FormOperationForCommand(command)
		if operation != want.operation || optional != want.optional {
			t.Errorf("%s = %d/%v, want %d/%v", command, operation, optional, want.operation, want.optional)
		}
	}
	if operation, optional := flowir.FormOperationForCommand("PRINTFORM"); operation != model.FormOperationNone || optional {
		t.Fatalf("PRINTFORM = %d/%v", operation, optional)
	}
}

func TestDynamicFormTargetKeepsRuntimeNameBoundaries(t *testing.T) {
	for _, source := range []string{`TRYCALLFORMF %"STOP,1"%`, `TRYCALLFORMF %"STOP(1)"%`, `TRYCALLFORMF %" STOP"%`} {
		node := typedFormCFGNode(t, source)
		if call, ok := abstractFormCallReaderIn(node, floweval.MapStateView{Values: flowvalue.Env{}}, testFormOwner, flowir.NewExprArena(), flowir.NewExprArena()); ok {
			t.Fatalf("raw dynamic target %q acquired a static call: %#v", source, call)
		}
	}
	valid := typedFormCFGNode(t, `TRYCALLFORMF %"STOP"%`)
	call, ok := abstractFormCallReaderIn(valid, floweval.MapStateView{Values: flowvalue.Env{}}, testFormOwner, flowir.NewExprArena(), flowir.NewExprArena())
	if !ok || call.Target != "STOP" {
		t.Fatalf("valid dynamic target = %#v, %v", call, ok)
	}
}

func TestCompactFormVerificationCacheAndTransientSeed(t *testing.T) {
	facts := []application.FormFact{{
		Name: "TARGET", Value: pkvalue.String("STOP"), Auth: "target-v1", Present: true,
	}}
	scratch := flowcertificate.NewFormContext()
	arena := flowir.NewExprArena()
	for range 2 {
		if !verifyCompactFormTargetFacts(1, "STOP", "%TARGET%", facts, scratch) {
			t.Fatal("compact target was not verified")
		}
	}
	if verifyCompactFormTargetFacts(1, "STOP", "OTHER_%TARGET%", facts, scratch) {
		t.Fatal("verification cache reused a different source template")
	}
	if len(scratch.FormProofs) != 2 {
		t.Fatalf("verification cache entries = %d", len(scratch.FormProofs))
	}

	node := typedFormCFGNode(t, "CALLFORM %TARGET%")
	current, ok := abstractFormCallReaderTransientIn(
		node, floweval.MapStateView{Values: flowvalue.Env{"TARGET": flowvalue.StringConstant("STOP")}},
		testFormOwner, arena, arena, scratch,
	)
	if !ok || current.FormSeed != nil {
		t.Fatalf("transient call = %#v, %v", current, ok)
	}
}

func TestTypedCFGFormProofSupportsMixedInterpolation(t *testing.T) {
	node := typedFormCFGNode(t, "TRYCALLFORM MAP_%RESULTS%_{TFLAG:1}(AA)")
	_, target, _, _, ok := flowcfg.CfgNodeIR(node).CachedFormTargetIdentity()
	if !ok || !target.Complete || target.Ambiguous {
		t.Fatalf("typed target = %#v, %v", target, ok)
	}
	facts := []application.FormFact{
		{Name: "$ARRAY:TFLAG:1", Value: pkvalue.Constant(2), Auth: "fixture", Present: true},
		{Name: "RESULTS", Value: pkvalue.String("HOME"), Auth: "fixture", Present: true},
	}
	if !application.VerifyCanonicalFormTargetFacts(node.Operands(), "MAP_HOME_2", facts) {
		t.Fatal("mixed typed FORM target was not canonically evaluated")
	}
}

func assertExactFormSummaryCall(t *testing.T, source, target string, state flowvalue.Env) {
	t.Helper()
	node := typedFormCFGNode(t, source)
	current, ok := abstractFormCallReaderIn(
		node, floweval.MapStateView{Values: state}, testFormOwner, flowir.NewExprArena(), flowir.NewExprArena(),
	)
	if !ok || current.Target != target || current.FormSeed == nil {
		t.Fatalf("resolved %q = %#v, %v", source, current, ok)
	}
	current.FormSeed.Proof = issueAuthorizedFormProof(t, node, target, current.FormSeed.Proof.Facts)
	if !application.VerifyFormTargetProof(node.Operands(), target, current.FormSeed.Proof) {
		t.Fatalf("FORM call %q was not authenticated", source)
	}

}

func issueAuthorizedFormProof(t *testing.T, node flowcfg.Node, target string, facts []application.FormFact) *application.FormTargetProof {
	t.Helper()
	declarations := make([]pklineage.MutationDeclaration, 0, len(facts))
	for _, fact := range facts {
		if fact.Name == "" || !fact.Present || !fact.Value.Tracked() || fact.Name[0] == '$' {
			continue
		}
		literal := strconv.Itoa(fact.Value.Min)
		command := "#DIM"
		if fact.Value.Kind == pkvalue.StringValue {
			literal = strconv.Quote(fact.Value.Text)
			command = "#DIMS"
		}
		declarations = append(declarations, pklineage.MutationDeclaration{
			Name: fact.Name, Source: command + " CONST " + fact.Name + " = " + literal,
		})
	}
	proof := pkclaims.IssueFormTargetProof(pkclaims.FormTargetWitness{
		CFG: graph.CFGCertificate{
			NamePolicy:       flowcfg.CfgNodeIR(node).NamePolicy(),
			FunctionIdentity: flowir.StatementFunctionIdentity(flowcfg.CfgNodeIR(node)),
			Nodes:            []graph.Node{{Source: node.Text()}},
		},
		Node:      0,
		Target:    target,
		Facts:     facts,
		Constants: declarations,
	})
	if proof == nil {
		t.Fatalf("source-authorized FORM proof was not issued for %q", node.Text())
	}
	return proof
}

func typedFormCFGNode(t *testing.T, source string) flowcfg.Node {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("@"+testFormOwner+"\n"+source+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	sources := loaded.Project.SourceView()
	if len(sources) != 1 || len(sources[0].Lines) < 2 {
		t.Fatalf("typed FORM fixture sources = %#v", sources)
	}
	line := sources[0].Lines[1]
	view := flowir.NewModelStatementView(sources[0].IR, sources)
	ir := flowir.Statement{Model: view, ID: uint32(line.Statement)}
	file := &flowir.Source{Path: sources[0].Path, Model: view, Flow: model.NewFlowFile(sources[0], []model.FlowLine{model.NewFlowLine(line.Statement, model.CFGNone)})}
	statement := ir.Statement()
	return flowcfg.Node{Source: file, CommandName: statement.Command, StatementKind: statement.Kind, Expression: ir.CachedExpression(), ConditionTrue: -1}
}

func verifyCompactFormTargetFacts(statement model.StatementID, target, source string, facts []application.FormFact, cache *flowcertificate.FormCache) bool {
	return verifyCompactFormTargetFactsWithProfile(statement, target, source, facts, cache, pkvalue.EngineCommon)
}

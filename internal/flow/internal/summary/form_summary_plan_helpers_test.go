package summary

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"

	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"

	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func formSummaryPlanFixture(t *testing.T, command string) (flowcfg.Node, flowcall.SummaryInvocation) {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, "main.erb")
	if err := os.WriteFile(path, []byte("@"+formSummaryPlanOwner+"\n"+command+"\n"), 0o644); err != nil {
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
	source := &flowir.Source{
		Path: path, Model: view,
		Flow: model.NewFlowFile(sources[0], []model.FlowLine{model.NewFlowLine(line.Statement, model.CFGNone)}),
	}
	ir := source.Line(0)
	node := flowcfg.Node{
		Source: source, SourceIndex: 0, CommandName: ir.Statement().Command,
		StatementKind: ir.Statement().Kind, Expression: ir.CachedExpression(), ConditionTrue: -1,
	}
	targetID, target, _, _, ok := ir.CachedFormTargetIdentity()
	if !ok || !target.Complete || target.Ambiguous {
		t.Fatalf("typed FORM target = %#v, %v", target, ok)
	}
	facts := []application.FormFact{{Name: "TARGET", Value: pkvalue.String("STOP"), Auth: "fixture", Present: true}}
	proof := issueAuthorizedFormSummaryPlanProof(t, node, "STOP", facts)
	invocation := flowcall.SummaryInvocation{
		At: node.Location(), Target: "STOP", Statement: model.StatementID(ir.Index()),
		Optional: target.Optional, Tail: target.Operation == model.FormOperationJump,
		FormSeed: &flowcall.FormTargetSeed{
			Statement: model.StatementID(ir.Index()), TargetID: targetID,
			Operation: target.Operation, Proof: proof,
		},
	}
	return node, invocation
}

func issueAuthorizedFormSummaryPlanProof(t *testing.T, node flowcfg.Node, target string, facts []application.FormFact) *application.FormTargetProof {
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
	ir := flowcfg.CfgNodeIR(node)
	proof := pkclaims.IssueFormTargetProof(pkclaims.FormTargetWitness{
		CFG: graph.CFGCertificate{
			NamePolicy:       ir.NamePolicy(),
			FunctionIdentity: flowir.StatementFunctionIdentity(ir),
			Nodes:            []graph.Node{{Source: node.Text()}},
		},
		Node: 0, Target: target, Facts: facts, Constants: declarations,
	})
	if proof == nil {
		t.Fatalf("source-authorized FORM proof was not issued for %q", node.Text())
	}
	return proof
}

func formSummaryPlanCapability(t *testing.T, name string) *pksummary.SummaryCapability {
	t.Helper()
	verified := pksummary.VerifySummaryClaims([]pksummary.SummaryFunction{{
		Name: name, Header: "@" + name, RequestCapability: true, ClaimMayReturn: true,
	}}, nil)[name]
	if !verified.Capability.Valid() {
		t.Fatalf("missing %s summary capability: %#v", name, verified)
	}
	return verified.Capability
}

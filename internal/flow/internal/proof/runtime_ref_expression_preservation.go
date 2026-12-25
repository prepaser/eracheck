package proof

import (
	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	"slices"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func (v runtimeFactLineageVerifier) RefExpressionPreservation(node flowcfg.Node, invocation flowcall.SummaryInvocation, summary flowcall.Summary, previous []pklineage.RuntimeExpressionCallPreservationWitness) *pklineage.RuntimeRefExpressionPreservationWitness {
	if v.proof == nil || (!slices.Contains(summary.ReturnRefs, true) && summary.Certified&flowcall.SummaryCertifiedBranchReturn == 0) {
		return nil
	}
	bundle := pksummary.SummaryCallCapability{Capability: summary.Capability, Revision: summary.SourceRevision, Debug: summary.Capability.Debug()}
	if !bundle.HasRefParameters() {
		return nil
	}
	ir := flowcfg.CfgNodeIR(node)
	statement := model.StatementID(ir.Index())
	source := flowcertificate.SummaryDeclarationSource{Authority: v.proof, Owner: v.proof.Evidence.Owner(statement), Statement: statement}
	expression := invocation.Target + "(" + strings.Join(invocation.Args, ",") + ")"
	actuals := flowcertificate.RuntimeFactCallActuals(invocation, ir.NamePolicy())
	actual := application.SummaryActualWitness{
		Expression:   expression,
		Site:         application.CallSiteWitness{Source: "CALL " + expression, NamePolicy: ir.NamePolicy(), SyntaxPolicy: flowcfg.CfgNodeSyntaxPolicy(node), Profile: v.proof.Profile, Command: "CALL", Target: invocation.Target, Actuals: actuals},
		Declarations: make(map[int]proofsource.ArrayDeclarationWitness),
	}
	for index, operand := range actuals {
		if !bundle.ReadOnlyRefParameter(index) {
			continue
		}
		if declaration, ok := source.Lookup(operand.Name); ok {
			actual.Declarations[index] = declaration
		}
	}
	occurrence := 0
	for _, call := range previous {
		if call.Ref != nil && call.Ref.Actual.Expression == expression {
			occurrence++
		}
	}
	witness, ok := pklineage.BindRuntimeRefExpressionPreservationAt(source, uint32(statement), expression, actual, bundle, occurrence)
	if !ok {
		return nil
	}
	return &witness
}

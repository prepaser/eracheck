package eval

import (
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestIncomingCertifiedSummaryDependenciesAcceptsSourceBoundReturn(t *testing.T) {
	summary := summaryDependencyFixture(t, "F", nil, "7")
	pending, ok := incomingCertifiedSummaryDependencies(
		"$FUNC:F\x1fVALUE",
		MapStateView{Values: flowvalue.Env{"$FUNC:F": flowvalue.Constant(7), "VALUE": flowvalue.Constant(1)}},
		map[string]flowcall.Summary{"F": summary},
	)
	if !ok || !pending["VALUE"] || len(pending) != 1 {
		t.Fatalf("pending = %#v, ok = %v", pending, ok)
	}
}

func TestIncomingCertifiedSummaryDependenciesRejectsUnboundFormal(t *testing.T) {
	summary := summaryDependencyFixture(t, "F", []string{"ARG"}, "ARG")
	state := MapStateView{Values: flowvalue.Env{"$SUMMARY:F": flowvalue.StringConstant("ARG"), "VALUE": flowvalue.Constant(1)}}
	if pending, ok := incomingCertifiedSummaryDependencies("$FUNC:F\x1fVALUE", state, map[string]flowcall.Summary{"F": summary}); ok || pending != nil {
		t.Fatalf("accepted formal dependency without typed call binding: %#v, %v", pending, ok)
	}
}

func TestSummaryCallBindingRejectsDynamicAndNestedActuals(t *testing.T) {
	summary := summaryDependencyFixture(t, "F", []string{"ARG"}, "ARG")
	effects := map[string]flowcall.Summary{"F": summary}
	state := MapStateView{Values: flowvalue.Env{"VALUE": flowvalue.Constant(1)}}
	for _, source := range []string{"F(VALUES:INDEX)", "F(G(VALUE))"} {
		arena := flowir.NewExprArena()
		id, ok := flowir.ParseExprInto(arena, source)
		if !ok {
			t.Fatalf("failed to parse %q", source)
		}
		if bindings, ok := CertifiedSummaryCallBindingsWithState(flowir.ExprRef{Arena: arena, ID: id}, effects, state); ok || bindings != nil {
			t.Fatalf("accepted unsafe actual %q: %#v, %v", source, bindings, ok)
		}
	}
}

func TestSummaryCallBindingCollectsMultipleExactActualFacts(t *testing.T) {
	verified := pksummary.VerifySummaryClaims([]pksummary.SummaryFunction{{
		Name: "F", Header: "@F(LEFT,RIGHT)", Parameters: []string{"LEFT", "RIGHT"}, RefParameters: []bool{false, false},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF LEFT + RIGHT"}}}, ClaimMayReturn: true,
		ClaimExpression: "LEFT+RIGHT", ClaimDependencies: []uint64{3}, ClaimPure: true, RequestCapability: true,
	}}, nil)["F"]
	if verified.Capability == nil || !verified.Capability.Valid() {
		t.Fatalf("missing multi-formal capability: %#v", verified)
	}
	effects := map[string]flowcall.Summary{"F": {
		Capability: verified.Capability, SourceRevision: verified.Capability.SourceRevision(),
		Certified:    flowcall.SummaryCertifiedReturnExpression | flowcall.SummaryCertifiedDependencies | flowcall.SummaryCertifiedPurity,
		ReturnParams: []string{"LEFT", "RIGHT"}, ReturnState: flowcall.FunctionReturnMay, MayReturn: true,
	}}
	operand := flowir.NewOperandIRIn(flowir.NewExprArena(), "F(VALUE, TABLE:1)")
	bindings, ok := CertifiedSummaryCallBindingsWithState(flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}, effects, MapStateView{Values: flowvalue.Env{"VALUE": flowvalue.Constant(1), "$ARRAY:TABLE:1": flowvalue.Constant(2)}})
	if !ok || !bindings["VALUE"] || !bindings["$ARRAY:TABLE:1"] || len(bindings) != 2 {
		t.Fatalf("exact actual bindings = %#v, %v", bindings, ok)
	}
}

func TestIncomingCertifiedSummaryDependenciesRejectsStaleRevision(t *testing.T) {
	summary := summaryDependencyFixture(t, "F", nil, "7")
	summary.SourceRevision.Identity = "function:OTHER"
	state := MapStateView{Values: flowvalue.Env{"$FUNC:F": flowvalue.Constant(7)}}
	if pending, ok := incomingCertifiedSummaryDependencies("$FUNC:F", state, map[string]flowcall.Summary{"F": summary}); ok || pending != nil {
		t.Fatalf("accepted stale summary revision: %#v, %v", pending, ok)
	}
}

func TestIncomingCertifiedSummaryDependenciesRejectsUntrustedReturn(t *testing.T) {
	base := summaryDependencyFixture(t, "F", nil, "7")
	cases := map[string]struct {
		summary flowcall.Summary
		state   flowvalue.Env
	}{
		"missing capability":           {summary: flowcall.Summary{Certified: flowcall.SummaryCertifiedReturnValue, ReturnValue: flowvalue.Constant(7), ReturnState: flowcall.FunctionReturnMay, MayReturn: true}, state: flowvalue.Env{"$FUNC:F": flowvalue.Constant(7)}},
		"stale value":                  {summary: base, state: flowvalue.Env{"$FUNC:F": flowvalue.Constant(8)}},
		"missing return certification": {summary: func() flowcall.Summary { value := base; value.Certified = 0; return value }(), state: flowvalue.Env{"$FUNC:F": flowvalue.Constant(7)}},
		"non returning": {summary: func() flowcall.Summary {
			value := base
			value.ReturnState = flowcall.FunctionReturnNever
			value.MayReturn = false
			return value
		}(), state: flowvalue.Env{"$FUNC:F": flowvalue.Constant(7)}},
	}
	for name, current := range cases {
		t.Run(name, func(t *testing.T) {
			if pending, ok := incomingCertifiedSummaryDependencies("$FUNC:F", MapStateView{Values: current.state}, map[string]flowcall.Summary{"F": current.summary}); ok || pending != nil {
				t.Fatalf("accepted untrusted summary: %#v, %v", pending, ok)
			}
		})
	}
}

func TestIncomingCertifiedSummaryDependenciesRejectsDependencyBearingReturn(t *testing.T) {
	base := summaryDependencyFixture(t, "F", nil, "7")
	dependent := flowvalue.WithAbstractDependency(flowvalue.Constant(7), flowvalue.AbstractSymbolProof, "GLOBAL")
	state := MapStateView{Values: flowvalue.Env{"$FUNC:F": dependent, "GLOBAL": flowvalue.Constant(1)}}
	for _, certified := range []flowcall.Summary{
		{Certified: flowcall.SummaryCertifiedReturnValue},
		{Certified: flowcall.SummaryCertifiedReturnValue | flowcall.SummaryCertifiedDependencies},
	} {
		summary := base
		summary.Certified = certified.Certified
		summary.ReturnValue = dependent
		if pending, ok := incomingCertifiedSummaryDependencies("$FUNC:F", state, map[string]flowcall.Summary{"F": summary}); ok || pending != nil {
			t.Fatalf("accepted dependency-bearing summary: %#v, %v", pending, ok)
		}
	}
}

func TestIncomingCertifiedSummaryDependenciesRejectsUnknownDollarFact(t *testing.T) {
	for _, dependency := range []string{"$STATE:MAP:item", "$EXISTVAR:X", "$UNKNOWN:X", "$FUNC:"} {
		if pending, ok := incomingCertifiedSummaryDependencies(dependency, nil, nil); ok || pending != nil {
			t.Fatalf("accepted unknown dependency %q: %#v, %v", dependency, pending, ok)
		}
	}
}

func summaryDependencyFixture(t *testing.T, name string, params []string, expression string) flowcall.Summary {
	t.Helper()
	header := "@" + name
	if len(params) != 0 {
		header += "(" + params[0] + ")"
	}
	verified := pksummary.VerifySummaryClaims([]pksummary.SummaryFunction{{
		Name: name, Header: header, Parameters: params, RefParameters: make([]bool, len(params)),
		CFG:            graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF " + expression}}},
		ClaimMayReturn: true, ClaimReturn: flowcertificate.KernelProofValue(flowvalue.Constant(7)), ClaimExpression: expression,
		ClaimDependencies: []uint64{(uint64(1) << uint(len(params))) - 1}, ClaimPure: true, RequestCapability: true,
	}}, nil)[name]
	if verified.Capability == nil || !verified.Capability.Valid() {
		t.Fatalf("missing formal capability: %#v", verified)
	}
	return flowcall.Summary{
		Capability: verified.Capability, SourceRevision: verified.Capability.SourceRevision(),
		Certified:   flowcall.SummaryCertifiedReturnValue | flowcall.SummaryCertifiedReturnExpression | flowcall.SummaryCertifiedDependencies | flowcall.SummaryCertifiedPurity,
		ReturnValue: flowvalue.Constant(7), ReturnExpression: expression, ReturnParams: params,
		ReturnState: flowcall.FunctionReturnMay, MayReturn: true,
	}
}

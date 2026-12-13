package call

import (
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	"strings"
)

type FunctionReturnPlan struct {
	NamePolicy           pkpolicy.NamePolicy  `json:"-"`
	LiteralReturns       []flowir.ExprRef     `json:"-"`
	ReturnDirective      string               `json:"-"`
	LiteralGateDirective string               `json:"-"`
	ParameterReturns     []flowir.ExprRef     `json:"-"`
	ParameterDefault     bool                 `json:"-"` // Implicit fallthrough, not a formal argument default.
	ParameterValid       bool                 `json:"-"`
	Calls                []string             `json:"-"`
	AllCalls             []string             `json:"-"`
	BindingCalls         []string             `json:"-"`
	ExecutionCalls       []string             `json:"-"`
	Engine               string               `json:"-"`
	LiteralInvalid       bool                 `json:"-"`
	ParameterShape       bool                 `json:"-"`
	PureShape            bool                 `json:"-"`
	DirectUnsafe         bool                 `json:"-"`
	Structured           StructuredReturnPlan `json:"-"`
}

func FunctionSummaryFacts(summaries map[string]Summary) flowvalue.Env {
	facts := make(flowvalue.Env, len(summaries)*2)
	for name, summary := range summaries {
		if summary.Certified&SummaryCertifiedReturnValue != 0 && summary.ReturnValue.Tracked() {
			facts["$FUNC:"+name] = summary.ReturnValue
		}
		const expressionCertification = SummaryCertifiedReturnExpression |
			SummaryCertifiedDependencies | SummaryCertifiedPurity
		if summary.Certified&expressionCertification == expressionCertification &&
			summary.ReturnExpression != "" && summary.ReturnExpr.ID != 0 {
			facts[flowvalue.SummaryMetadataPrefix+name] = flowvalue.Value{Kind: flowvalue.StringValue, Text: encodeSummaryCallMetadata(summary)}
			facts["$SUMMARY:"+name] = flowvalue.Value{
				Kind: flowvalue.StringValue, Text: summary.ReturnExpression,
				Expression:   summary.ReturnExpr,
				Dependencies: encodedReturnParameters(summary),
			}
		}
		if summary.Certified&SummaryCertifiedPurity != 0 && summary.ReturnPure {
			facts["$PUREFUNC:"+name] = flowvalue.Constant(1)
		}
		if summary.Certified&SummaryCertifiedParameterizedGate != 0 && summary.ParameterizedGate.Name() != "" &&
			summary.Capability != nil && summary.Capability.ValidForRevision(summary.SourceRevision) {
			if _, exists := facts["$SUMMARY:"+name]; exists {
				continue
			}
			facts["$SUMMARY:"+name] = flowvalue.Value{Kind: flowvalue.StringValue}
		}
	}
	return facts
}

func encodedReturnParameters(summary Summary) string {
	params := append([]string(nil), summary.ReturnParams...)
	for i := range params {
		word := i / 64
		if word >= len(summary.ReturnDeps.Formals) ||
			summary.ReturnDeps.Formals[word]&(uint64(1)<<uint(i%64)) == 0 {
			params[i] = ""
		}
	}
	return strings.Join(params, "\x1f")
}

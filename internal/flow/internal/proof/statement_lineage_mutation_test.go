package proof

import (
	"testing"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestStatementLineageAuthenticatesNestedMutations(t *testing.T) {
	for _, test := range []struct {
		source, target, value, operator, call string
		raw, want                             bool
	}{
		{"USER_Y = ABS(++USER_X)", "USER_Y", "ABS(++USER_X)", "=", "ABS", false, false},
		{"USER_Y = ABS(USER_X)", "USER_Y", "ABS(USER_X)", "=", "ABS", false, true},
		{"USER_S = TOSTR(++USER_X)", "USER_S", "TOSTR(++USER_X)", "=", "TOSTR", true, true},
		{"USER_S = {++USER_X}", "USER_S", "{++USER_X}", "=", "", true, false},
		{"USER_S '= TOSTR(++USER_X)", "USER_S", "TOSTR(++USER_X)", "'=", "TOSTR", false, false},
	} {
		t.Run(test.source, func(t *testing.T) {
			builder := model.NewIRBuilder([]string{test.source})
			parsed := model.ParseStatement(test.source)
			target := builder.AddOperand(builder.OwnedText(test.target))
			value := builder.AddOperand(builder.OwnedText(test.value))
			assignment := builder.AddAssignment(model.AssignmentRecord{Target: target, Value: value, Operator: builder.Intern(test.operator)})
			var calls model.ExpressionCallRange
			if test.call != "" {
				calls = builder.AddExpressionCalls([]model.ExpressionCallRecord{{Target: builder.Intern(test.call), Text: builder.OwnedText(test.call)}})
			}
			detail := builder.AddStatementDetail(model.StatementDetail{Assignment: assignment, Calls: calls})
			text := builder.SourceText(1, 0, uint32(len(test.source)))
			id := builder.AddStatement(model.StatementRecord{Text: text, Command: builder.Intern(parsed.Command), Location: model.SourceLocation{File: 1, Line: 1, Column: 1}, Detail: detail, Flags: model.StatementCallsParsed})
			source := model.SourceFile{ID: 1, Path: "test.erb", Text: test.source, IR: builder.Reader(), Lines: []model.SourceLine{{Line: 1, Statement: id, TextRef: text, Analyze: true}}}
			flow := model.NewFlowFile(source, []model.FlowLine{model.FlowLine(id)})
			irSource := flowir.Source{Path: source.Path, Model: flowir.NewModelStatementView(builder.Reader(), []model.SourceFile{source}), Flow: flow}
			node := flowcfg.Node{Source: &irSource, SourceIndex: 0, CommandName: parsed.Command, Scratch: &flowcfg.Frame{}, RawStringAssignment: test.raw}
			policy := pkpolicy.NamePolicy{Variables: pkpolicy.NameMatchFold, Functions: pkpolicy.NameMatchFold, Labels: pkpolicy.NameMatchFold, Configured: true}
			globals := []model.GlobalSymbol{
				{Name: "USER_Y", Known: true, Count: 1, Evidence: []model.DeclarationEvidence{{Source: "#DIM GLOBAL USER_Y"}}},
				{Name: "USER_X", Known: true, Count: 1, Evidence: []model.DeclarationEvidence{{Source: "#DIM GLOBAL USER_X"}}},
				{Name: "USER_S", Known: true, Count: 1, String: true, Evidence: []model.DeclarationEvidence{{Source: "#DIMS GLOBAL USER_S"}}},
			}
			authority := flowcertificate.NewRuntimeProofContextWithPolicy(builder.Reader(), nil, model.SemanticResult{Globals: globals}, model.LoaderFacts{}, policy)
			verifier := runtimeFactLineageVerifier{proof: authority, nodes: []flowcfg.Node{node}}
			if got := verifier.EvaluatedStatementPreserves(0, node, flowcfg.CfgNodeIR(node), "USER_X"); got != test.want {
				t.Fatalf("preserves USER_X = %v, want %v", got, test.want)
			}
		})
	}
}

package proof

import (
	"strings"
	"testing"

	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

const cfgPrivateFormOwner = "OWNER"

func cfgPrivateTypedFormNode(raw string) flowcfg.Node {
	builder := model.NewIRBuilder([]string{raw})
	parsed := model.ParseStatement(raw)
	text := builder.OwnedText(parsed.Text)
	parsedOperands := flowir.SplitArguments(parsed.Operands)
	operandIDs := make([]model.OperandID, 0, len(parsedOperands))
	for _, value := range parsedOperands {
		operandIDs = append(operandIDs, builder.AddOperand(builder.OwnedText(strings.TrimSpace(value))))
	}
	if len(operandIDs) == 0 {
		operandIDs = append(operandIDs, builder.AddOperand(builder.OwnedText(parsed.Operands)))
	}
	operation, optional := flowir.FormOperationForCommand(parsed.Command)
	targetSource := strings.TrimSpace(parsedOperands[0])
	formParts := make([]model.FormPartRecord, 0, 2)
	for len(targetSource) > 0 {
		start := strings.IndexAny(targetSource, "%{")
		if start < 0 {
			formParts = append(formParts, model.FormPartRecord{Text: builder.OwnedText(targetSource)})
			break
		}
		if start > 0 {
			formParts = append(formParts, model.FormPartRecord{Text: builder.OwnedText(targetSource[:start])})
		}
		open := targetSource[start]
		close := byte('%')
		if open == '{' {
			close = '}'
		}
		end := strings.IndexByte(targetSource[start+1:], close)
		if end < 0 {
			formParts = append(formParts, model.FormPartRecord{Text: builder.OwnedText(targetSource[start:])})
			break
		}
		end += start + 1
		expression := builder.AddOperand(builder.OwnedText(targetSource[start+1 : end]))
		formParts = append(formParts, model.FormPartRecord{Text: builder.OwnedText(targetSource[start : end+1]), Expression: expression, Numeric: open == '{'})
		targetSource = targetSource[end+1:]
	}
	parts := builder.AddFormParts(formParts)
	form := builder.AddFormTarget(model.FormTargetRecord{Parts: parts, Operation: operation, Optional: optional, Complete: operation != model.FormOperationNone})
	detail := model.StatementDetail{Operands: builder.AddOperandRange(operandIDs)}
	if operation != model.FormOperationNone && len(operandIDs) > 1 {
		detail.FormTarget = builder.AddFormTarget(model.FormTargetRecord{Parts: parts, Arguments: builder.AddOperandRange(operandIDs[1:]), HasArguments: true, Operation: operation, Optional: optional, Complete: operation != model.FormOperationNone})
	}
	if operation != model.FormOperationNone {
		if detail.FormTarget == 0 {
			detail.FormTarget = form
		}
	}
	detailID := builder.AddStatementDetail(detail)
	statement := builder.AddStatement(model.StatementRecord{
		Kind: parsed.Kind, Location: model.SourceLocation{File: 1, Line: 1, Column: 1}, Text: text,
		Command: builder.Intern(parsed.Command), Name: builder.Intern(parsed.Name), Target: builder.Intern(parsed.Target),
		First: builder.Intern(parsed.First), FirstKind: parsed.FirstKind, TokenCount: parsed.TokenCount,
		OperandStart: parsed.OperandStart, OperandLen: uint32(len(parsed.Operands)), Detail: detailID,
	})
	source := model.SourceFile{ID: 1, Path: "test.erb", Text: raw, IR: builder.Reader(), Lines: []model.SourceLine{{Line: 1, EndLine: 1, Statement: statement, TextRef: text, Analyze: true}}}
	flow := model.NewFlowFile(source, []model.FlowLine{model.FlowLine(statement)})
	irSource := flowir.Source{Path: source.Path, Model: flowir.NewModelStatementView(builder.Reader(), []model.SourceFile{source}), Flow: flow}
	return flowcfg.Node{Source: &irSource, SourceIndex: 0, CommandName: parsed.Command, StatementKind: parsed.Kind, ConditionTrue: -1, Scratch: &flowcfg.Frame{}}
}

func BenchmarkBraceFormProofCache(b *testing.B) {
	facts := []application.FormFact{{Name: "TARGET", Value: pkvalue.String("STOP"), Auth: "source-v1", Present: true}}
	for _, name := range []string{"cached", "reverify"} {
		b.Run(name, func(b *testing.B) {
			scratch := flowcertificate.NewFormContext()
			b.ReportAllocs()
			for b.Loop() {
				if name == "reverify" {
					scratch.Reset()
				}
				if !verifyCompactFormTargetFactsWithProfile(1, "STOP", "{TARGET}", facts, scratch, pkvalue.EngineCommon) {
					b.Fatal("proof rejected")
				}
			}
		})
	}
}

func TestBraceFormUsesTypedProofCache(t *testing.T) {
	node := cfgPrivateTypedFormNode("CALLFORM STOP_{TARGET}")
	scratch := flowcertificate.NewFormContext()
	arena := flowir.NewExprArena()
	state := floweval.MapStateView{Values: flowvalue.Env{"TARGET": flowvalue.Constant(1)}}
	for range 2 {
		call, ok := abstractFormCallReaderModeWithContext(node, state, cfgPrivateFormOwner, arena, arena, scratch, true)
		if !ok || call.Target != "STOP_1" || call.FormSeed == nil {
			t.Fatalf("typed brace target was not certified: %+v, %v", call, ok)
		}
	}
	if len(scratch.FormProofs) != 1 {
		t.Fatalf("same evidence missed cache: %d", len(scratch.FormProofs))
	}
	state.Values["TARGET"] = flowvalue.Constant(2)
	call, ok := abstractFormCallReaderModeWithContext(node, state, cfgPrivateFormOwner, arena, arena, scratch, true)
	if !ok || call.Target != "STOP_2" || len(scratch.FormProofs) != 2 {
		t.Fatal("changed fact reused a stale FORM target")
	}
	delete(state.Values, "TARGET")
	if _, ok := abstractFormCallReaderModeWithContext(node, state, cfgPrivateFormOwner, arena, arena, scratch, true); ok {
		t.Fatal("unknown target acquired an edge")
	}
	scratch.Reset()
	if len(scratch.FormProofs) != 0 {
		t.Fatal("function scratch retained FORM evidence")
	}
}

func cfgPrivateSource(lines []string) *flowir.Source {
	builder := model.NewIRBuilder([]string{strings.Join(lines, "\n")})
	statements := make([]model.StatementID, len(lines))
	modelLines := make([]model.SourceLine, len(lines))
	for index, raw := range lines {
		parsed := model.ParseStatement(raw)
		text := builder.OwnedText(parsed.Text)
		detail := model.StatementDetail{}
		trimmed := strings.TrimSpace(parsed.Operands)
		if strings.HasPrefix(trimmed, "=") {
			value := strings.TrimSpace(strings.TrimPrefix(trimmed, "="))
			targetOperand := builder.AddOperand(builder.OwnedText(parsed.Command))
			valueOperand := builder.AddOperand(builder.OwnedText(value))
			detail.Assignment = builder.AddAssignment(model.AssignmentRecord{Target: targetOperand, Value: valueOperand, Operator: builder.Intern("=")})
		} else if parsed.Operands != "" {
			operands := make([]model.OperandID, 0, 2)
			for _, operand := range flowir.SplitArguments(parsed.Operands) {
				operands = append(operands, builder.AddOperand(builder.OwnedText(strings.TrimSpace(operand))))
			}
			detail.Operands = builder.AddOperandRange(operands)
			if parsed.Command == "IF" || parsed.Command == "ELSEIF" || parsed.Command == "WHILE" || parsed.Command == "REPEAT" || parsed.Command == "SIF" || parsed.Command == "RETURNF" {
				detail.Expression = detail.Operands.Start
			}
		}
		detailID := builder.AddStatementDetail(detail)
		statements[index] = builder.AddStatement(model.StatementRecord{
			Kind: parsed.Kind, Location: model.SourceLocation{File: 1, Line: uint32(index + 1), Column: 1}, Text: text,
			Command: builder.Intern(parsed.Command), Name: builder.Intern(parsed.Name), Target: builder.Intern(parsed.Target),
			First: builder.Intern(parsed.First), FirstKind: parsed.FirstKind, TokenCount: parsed.TokenCount,
			OperandStart: parsed.OperandStart, OperandLen: uint32(len(parsed.Operands)), Detail: detailID,
		})
		modelLines[index] = model.SourceLine{Line: uint32(index + 1), EndLine: uint32(index + 1), Statement: statements[index], TextRef: text, Analyze: true}
	}
	source := model.SourceFile{ID: 1, Path: "filtered.ERB", Text: strings.Join(lines, "\n"), IR: builder.Reader(), Lines: modelLines}
	flowLines := make([]model.FlowLine, len(statements))
	for index, statement := range statements {
		flowLines[index] = model.FlowLine(statement)
	}
	flow := model.NewFlowFile(source, flowLines)
	return &flowir.Source{Path: source.Path, Model: flowir.NewModelStatementView(builder.Reader(), []model.SourceFile{source}), Flow: flow}
}

func TestCFGFunctionFilterSkipsNonFormBodies(t *testing.T) {
	source := cfgPrivateSource([]string{"@PLAIN", "PRINTL plain", "@FORM", "PRINTL form"})
	metrics := &flowreport.Metrics{}
	result := &WorkResult{Metrics: metrics}
	calls := []flowcall.Call{}
	stream := newCFGStream(CfgStreamConfig{
		Result: result, Path: source.Path, Source: source, Functions: map[string]flowir.Function{},
		Summaries: flowvalue.Env{}, SymbolFacts: flowvalue.Env{}, Available: map[string]bool{}, Calls: &calls,
		DeadLines: map[flowir.Location]bool{}, Effects: map[string]flowcall.Summary{}, Invocations: map[flowir.Location][]flowcall.SummaryInvocation{},
		Scratch: &flowcfg.Frame{}, ClosedProfile: true, FunctionFilter: map[string]bool{"FORM": true}, Metrics: metrics,
	})
	for index := 0; index < source.LineCount(); index++ {
		stream.Consume(index, source.Line(index))
	}
	stream.Finish()
	if metrics.CfgFunctions != 1 {
		t.Fatalf("filtered CFG functions = %d, want 1", metrics.CfgFunctions)
	}
}

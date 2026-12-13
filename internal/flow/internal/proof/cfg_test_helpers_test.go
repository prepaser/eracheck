package proof

import (
	"strings"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/model"
)

func cfgPrivateProofNode(raw string) flowcfg.Node {
	return cfgPrivateProofNodeAt(flowir.Location{File: "test.erb", Line: 1}, raw)
}

func cfgPrivateProofNodeAt(at flowir.Location, raw string) flowcfg.Node {
	if at.File == "" {
		at.File = "test.erb"
	}
	if at.Line == 0 {
		at.Line = 1
	}
	builder := model.NewIRBuilder([]string{raw})
	parsed := model.ParseStatement(raw)
	text := builder.OwnedText(parsed.Text)
	record := model.StatementRecord{
		Kind: parsed.Kind, Location: model.SourceLocation{File: 1, Line: uint32(at.Line), Column: uint32(max(at.Column, 1))},
		Text: text, Command: builder.Intern(parsed.Command), Name: builder.Intern(parsed.Name),
		Target: builder.Intern(parsed.Target), First: builder.Intern(parsed.First), FirstKind: parsed.FirstKind,
		TokenCount: parsed.TokenCount, OperandStart: parsed.OperandStart, OperandLen: uint32(len(parsed.Operands)),
	}
	detail := model.StatementDetail{}
	trimmedOperands := strings.TrimSpace(parsed.Operands)
	if strings.HasPrefix(trimmedOperands, "=") {
		value := strings.TrimSpace(strings.TrimPrefix(trimmedOperands, "="))
		targetOperand := builder.AddOperand(builder.OwnedText(parsed.Command))
		valueOperand := builder.AddOperand(builder.OwnedText(value))
		detail.Assignment = builder.AddAssignment(model.AssignmentRecord{
			Target: targetOperand, Value: valueOperand, Operator: builder.Intern("="),
		})
	} else if trimmedOperands != "" {
		operands := make([]model.OperandID, 0, 2)
		for _, operand := range flowir.SplitArguments(parsed.Operands) {
			operands = append(operands, builder.AddOperand(builder.OwnedText(strings.TrimSpace(operand))))
		}
		detail.Operands = builder.AddOperandRange(operands)
		if parsed.Command == "IF" || parsed.Command == "ELSEIF" || parsed.Command == "WHILE" ||
			parsed.Command == "REPEAT" || parsed.Command == "SIF" || parsed.Command == "RETURNF" || parsed.Command == "SELECTCASE" {
			detail.Expression = detail.Operands.Start
		}
	}
	if detail != (model.StatementDetail{}) {
		record.Detail = builder.AddStatementDetail(detail)
	}
	statement := builder.AddStatement(record)
	source := model.SourceFile{
		ID: 1, Path: at.File, Text: raw, IR: builder.Reader(),
		Lines: []model.SourceLine{{Line: uint32(at.Line), EndLine: uint32(at.Line), Statement: statement, TextRef: text, Analyze: true}},
	}
	flow := model.NewFlowFile(source, []model.FlowLine{model.FlowLine(statement)})
	irSource := flowir.Source{
		Path: at.File, Model: flowir.NewModelStatementView(builder.Reader(), []model.SourceFile{source}), Flow: flow,
	}
	node := flowcfg.Node{Source: &irSource, SourceIndex: 0, CommandName: parsed.Command, StatementKind: parsed.Kind, ConditionTrue: -1, Scratch: &flowcfg.Frame{}}
	node.Evaluated = node.Scratch.EvaluatedOperands(flowcfg.CfgNodeIR(node), false)
	return node
}

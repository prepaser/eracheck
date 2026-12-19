package analysis

import (
	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/check"
)

func (a *projectAnalyzer) assignmentType(reader model.IRReader, assignment model.AssignmentRecord) (stringTarget, known, conditional bool) {
	target, ok := reader.Operand(assignment.Target)
	if !ok {
		return false, false, false
	}
	node, ok := reader.Expr(target.Expr)
	if !ok || node.Kind != model.ExprName && node.Kind != model.ExprArray {
		return false, false, false
	}
	name := a.names.VariableReference(reader.Symbol(node.Symbol()))
	if a.unknownConditionalVariable(name) {
		return false, false, true
	}
	if value, known := a.variableValueType(name); known {
		return value, true, false
	}
	binding, known := (sourceLookup{a}).Predeclared(name)
	if known {
		return binding.String, true, false
	}
	spec, found := contracts.SystemVariableSpecFor(name)
	return spec.Value == contracts.VariableString, found && !spec.Modeled && contracts.ReadonlyBuiltinVariable(name), false
}

func (a *projectAnalyzer) assignment(source model.SourceFile, statement model.StatementID, record model.StatementRecord, at model.Location) {
	if record.Flags&model.StatementMutationTargetFlag == 0 || record.Target == 0 {
		return
	}
	name := a.names.VariableReference(source.IR.Symbol(record.Target))
	var issues []model.DiagnosticCandidate
	if symbol, ok := a.variable(name); ok {
		issues = check.CheckConstAssignment(at, name, symbol.Constant)
	} else if a.names.VariableKnown() && name == Key(name) && !a.unknownConditionalVariable(name) {
		issues = check.CheckReadonlyAssignment(at, name, false)
	}
	a.result.Candidates = append(a.result.Candidates, issues...)
	if len(issues) == 0 {
		return
	}
	target := a.assignmentRuntimeTarget(source, record)
	if target.Name == "" {
		target = model.ActualOperand{Kind: model.ActualName, Name: name, Exact: true}
	}
	a.recordRuntimeEffect(statement, 0, model.RuntimeEffectVariable, model.RuntimeEffectDirectAssignment, model.RuntimeEffectRejected, target)
}

func (a *projectAnalyzer) assignmentRuntimeTarget(source model.SourceFile, record model.StatementRecord) model.ActualOperand {
	detail, ok := source.IR.StatementDetail(record.Detail)
	if !ok {
		return model.ActualOperand{}
	}
	assignment, ok := source.IR.Assignment(detail.Assignment)
	if !ok {
		return model.ActualOperand{}
	}
	operand, ok := source.IR.Operand(assignment.Target)
	if !ok {
		return model.ActualOperand{}
	}
	target := a.argument(source.IR.Text(operand.Text)).Actual
	if target.Kind == model.ActualName {
		target.Exact = true
	}
	return target
}

func (a *projectAnalyzer) recordRuntimeEffect(statement model.StatementID, site uint32, family model.RuntimeEffectFamily, operation model.RuntimeEffectOperation, status model.RuntimeEffectStatus, target model.ActualOperand) {
	if a.uncertainLine && status == model.RuntimeEffectCertified {
		status = model.RuntimeEffectUnknown
	}
	if status == model.RuntimeEffectCertified && family != model.RuntimeEffectNamedVariable &&
		family != model.RuntimeEffectCharacter {
		return
	}
	a.result.RuntimeEffects = append(a.result.RuntimeEffects, model.RuntimeEffect{
		Statement: statement, Site: site, Family: family, Operation: operation, Status: status, Target: target,
	})
}

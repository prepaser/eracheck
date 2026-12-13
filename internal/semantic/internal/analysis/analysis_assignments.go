package analysis

import (
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/check"
)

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

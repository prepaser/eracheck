package check

import (
	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

type CommandChecker struct{ checker *Checker }

type MethodChecker struct{ checker *Checker }

type SourceChecker struct{ checker *Checker }

type CommandInput struct {
	Source      model.SourceFile
	Record      model.StatementRecord
	Statement   model.Statement
	StatementID model.StatementID
	At          model.Location
}

type SourceInput struct {
	Source      model.SourceFile
	Reader      model.IRReader
	Detail      model.StatementDetail
	Record      model.StatementRecord
	StatementID model.StatementID
	At          model.Location
	Command     string
	Current     *model.FunctionSymbol
}

type MethodInput struct {
	Reference       model.ExpressionReference
	Spec            contracts.BuiltinSpec
	Phase           contracts.ValidationPhase
	MetadataIgnored bool
}

func NewCommandChecker(host Host, config model.Config, loader model.LoaderFacts, policy NamePolicy, scope Scope) CommandChecker {
	return CommandChecker{checker: New(host, config, policy, loader, scope)}
}

func NewMethodChecker(host Host, config model.Config, loader model.LoaderFacts, policy NamePolicy, scope Scope) MethodChecker {
	return MethodChecker{checker: New(host, config, policy, loader, scope)}
}

func NewSourceChecker(host Host, config model.Config, loader model.LoaderFacts, policy NamePolicy, scope Scope, context SourceContext) SourceChecker {
	checker := New(host, config, policy, loader, scope)
	checker.source = context
	return SourceChecker{checker: checker}
}

func bindChecker(c *Checker, host Host, config model.Config, loader model.LoaderFacts, policy NamePolicy, scope Scope) *Checker {
	if c == nil {
		return New(host, config, policy, loader, scope)
	}
	c.host, c.config, c.loader, c.names, c.scope = host, config, loader, policy, scope
	c.function, c.sourcesComplete = scope.Function, scope.SourcesComplete
	c.validationPhase, c.source = contracts.ValidationParse, nil
	c.resetReport()
	return c
}

func (c CommandChecker) Bind(host Host, config model.Config, loader model.LoaderFacts, policy NamePolicy, scope Scope) CommandChecker {
	c.checker = bindChecker(c.checker, host, config, loader, policy, scope)
	return c
}

func (c MethodChecker) Bind(host Host, config model.Config, loader model.LoaderFacts, policy NamePolicy, scope Scope) MethodChecker {
	c.checker = bindChecker(c.checker, host, config, loader, policy, scope)
	return c
}

func (c SourceChecker) Bind(host Host, config model.Config, loader model.LoaderFacts, policy NamePolicy, scope Scope, context SourceContext) SourceChecker {
	c.checker = bindChecker(c.checker, host, config, loader, policy, scope)
	c.checker.source = context
	return c
}

func (c CommandChecker) Check(input CommandInput) Report {
	c.checker.resetReport()
	c.checker.commandContract(input.Source, input.StatementID, input.Record, input.Statement, input.At)
	return c.checker.Result()
}

func (c CommandChecker) Context(input CommandInput, invalidAddDef bool) []model.DiagnosticCandidate {
	return contracts.CheckCommandContext(
		input.At,
		input.Statement.Command,
		contracts.DisabledReferenceCommand(input.Statement.Command) && !c.checker.customBuiltin(input.Statement.Command),
		c.checker.unimplementedVariableCommand(input.Source, input.Record, input.Statement),
		invalidAddDef,
	)
}

func (c MethodChecker) Values(input MethodInput) Report {
	c.checker.resetReport()
	c.checker.validationPhase = input.Phase
	if input.MetadataIgnored {
		return c.checker.Result()
	}
	if name := Key(input.Reference.Target); name == "DT_ROW_ADD" || name == "DT_ROW_SET" {
		c.checker.checkBuiltinRowContract(input.Reference, name)
		return c.checker.Result()
	}
	c.checker.checkBuiltinMethodValueContracts(input.Reference, input.Spec)
	return c.checker.Result()
}

func (c MethodChecker) References(input MethodInput) Report {
	c.checker.resetReport()
	c.checker.validationPhase = input.Phase
	c.checker.checkBuiltinMethodReferences(input.Reference)
	return c.checker.Result()
}

func (c MethodChecker) ValuesAndReferences(input MethodInput) Report {
	c.checker.resetReport()
	c.checker.validationPhase = input.Phase
	c.checker.checkBuiltinMethodValueContracts(input.Reference, input.Spec)
	c.checker.checkBuiltinMethodReferences(input.Reference)
	return c.checker.Result()
}

func (c SourceChecker) Division(input SourceInput) Report {
	c.checker.resetReport()
	c.checker.checkLiteralDivision(input.Source, input.StatementID, input.Record, input.At, input.Command)
	c.checker.checkFormattedPadding(input.Source, input.StatementID, input.At, input.Command)
	return c.checker.Result()
}

func (c SourceChecker) NumericAssignment(input SourceInput) Report {
	c.checker.resetReport()
	c.checker.checkNumericAssignmentSyntax(input.Reader, input.Detail, input.At)
	return c.checker.Result()
}

func (c SourceChecker) Control(input SourceInput) Report {
	c.checker.resetReport()
	statement := model.Statement{Command: input.Command}
	c.checker.checkLoopSourceFacts(input.Reader, input.Detail, statement, input.At)
	c.checker.checkReturnSourceFact(input.Reader, input.Detail, statement, input.At)
	return c.checker.Result()
}

func (c SourceChecker) Assignment(input SourceInput) Report {
	c.checker.resetReport()
	c.checker.checkDeclaredAssignmentType(input.Reader, input.Detail, input.At)
	if c.checker.continuousComparison(input.Reader, input.Record, input.Detail) {
		c.checker.result.Candidates = append(c.checker.result.Candidates, contracts.CheckSourceFacts(input.At, true, false)...)
	}
	return c.checker.Result()
}

func (c SourceChecker) Compatibility(input SourceInput) Report {
	c.checker.resetReport()
	if c.checker.doubleEqualSourceFact(input.Reader, input.Detail) {
		c.checker.result.Candidates = append(c.checker.result.Candidates, contracts.CheckSourceFacts(input.At, false, true)...)
	}
	return c.checker.Result()
}

func (c *Checker) resetReport() {
	c.result.Report = Report{}
}

package check

import (
	"fmt"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func (a *Checker) commandContract(source model.SourceFile, statementID model.StatementID, record model.StatementRecord, statement model.Statement, at model.Location) {
	spec, ok := contracts.BuiltinView(statement.Command)
	if ok && spec.Name != statement.Command {
		return
	}
	if ok && spec.Kind&contracts.BuiltinCommand != 0 && a.unavailableBuiltin(spec, statement.Command, contracts.BuiltinCommand) {
		a.result.Candidates = append(a.result.Candidates, unavailableBuiltinCandidate(at, "command", statement.Command, a.config.Engine))
		return
	}
	if !modeledCommand(spec, ok) {
		return
	}
	if spec.CommandArguments == contracts.BuiltinArgumentsDebugOnly && !a.config.Debug {
		return
	}
	if printValueOutputCommand(statement.Command) {
		a.checkPrintValueCommand(source, record, statement, at)
	}
	if stringOutputCommand(statement.Command) {
		a.checkPrintStringCommand(source, record, statement, at)
	}
	targets := contracts.ReadonlyCommandTargetArguments(statement.Command)
	var arguments []string
	if len(targets) > 0 || statement.Command == "ADDCHARA" || statement.Command == "ADDSPCHARA" {
		arguments = semanticOperandSources(source, record, statement.Operands)
	}
	candidateStart := len(a.result.Candidates)
	mutations := make([]model.MutationArgument, len(arguments))
	for _, i := range targets {
		if i >= len(arguments) {
			continue
		}
		argument := a.argument(arguments[i])
		_, shadowed := a.variable(argument.Actual.Name)
		shadowed = shadowed || !a.names.VariableKnown() || argument.Actual.Name != Key(argument.Actual.Name)
		mutations[i] = model.MutationArgument{Actual: argument.Actual, Shadowed: shadowed}
	}
	a.result.Candidates = append(a.result.Candidates, contracts.CheckReadonlyCommandTargets(at, statement.Command, targets, mutations)...)
	handled := a.dispatchCommandContract(spec.CommandContract, source, statementID, record, statement, at)
	if len(targets) != 0 {
		target := model.ActualOperand{}
		if len(targets) == 1 && targets[0] < len(mutations) {
			target = mutations[targets[0]].Actual
		}
		a.recordRuntimeEffect(statementID, 0, model.RuntimeEffectVariable, model.RuntimeEffectOperationUnknown,
			runtimeEffectStatus(a.result.Candidates[candidateStart:]), target)
	}
	if statement.Command == "ADDCHARA" || statement.Command == "ADDSPCHARA" {
		a.recordRuntimeEffect(statementID, 0, model.RuntimeEffectCharacter, model.RuntimeEffectOperationUnknown,
			a.characterCommandEffect(arguments, statement.Command), model.ActualOperand{})
	}
	if handled {
		return
	}
	a.checkFlowCommand(source, record, statement, at)
}

func (a *Checker) unavailableBuiltin(spec contracts.BuiltinSpec, name string, kind contracts.BuiltinKind) bool {
	if a.customBuiltin(name) || a.config.Engine != "emuera-em" && a.config.Engine != "emuera-1824" {
		return false
	}
	em, old := spec.EmueraEM, spec.Emuera1824
	if kind == contracts.BuiltinCommand {
		em = contracts.BuiltinCommandAvailable(spec, "emuera-em")
		old = contracts.BuiltinCommandAvailable(spec, "emuera-1824")
	}
	return (em || old) && (a.config.Engine == "emuera-em" && !em || a.config.Engine == "emuera-1824" && !old)
}

func unavailableBuiltinCandidate(at model.Location, kind, name, engine string) model.DiagnosticCandidate {
	return model.DiagnosticCandidate{At: at, Code: "ERA213", Message: fmt.Sprintf("%s %q is not registered in selected runtime %q", kind, name, engine)}
}

func modeledCommand(spec contracts.BuiltinSpec, exists bool) bool {
	if !exists || spec.Kind&contracts.BuiltinCommand == 0 || spec.CommandSupport != contracts.BuiltinModeled {
		return false
	}
	switch spec.CommandContract {
	case contracts.BuiltinContractFlow, contracts.BuiltinContractCharacter, contracts.BuiltinContractSimple,
		contracts.BuiltinContractArray, contracts.BuiltinContractStatement, contracts.BuiltinContractDisplay, contracts.BuiltinContractSave:
		return true
	}
	return false
}

func (a *Checker) dispatchCommandContract(contract contracts.BuiltinContractFamily, source model.SourceFile, statementID model.StatementID, record model.StatementRecord, statement model.Statement, at model.Location) bool {
	switch contract {
	case contracts.BuiltinContractCharacter:
		a.checkCharacterCommand(source, statementID, record, statement, at)
	case contracts.BuiltinContractSave:
		a.checkSaveCommand(source, record, statement, at)
	case contracts.BuiltinContractSimple:
		a.checkSimpleCommand(source, record, statement, at)
	case contracts.BuiltinContractArray:
		a.checkArrayCommand(source, statementID, record, statement, at)
	case contracts.BuiltinContractStatement:
		a.checkStatementCommand(source, record, statement, at)
	case contracts.BuiltinContractDisplay:
		a.checkDisplayCommand(source, record, statement, at)
	default:
		return false
	}
	return true
}

func (a *Checker) checkFlowCommand(source model.SourceFile, record model.StatementRecord, statement model.Statement, at model.Location) {
	add := func(message string) {
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{At: at, Code: "ERA156", Message: message})
	}
	rest := model.TrimSyntaxSpace(statement.Operands, model.DefaultSyntaxPolicy())
	switch statement.Command {
	case "DT_COLUMN_OPTIONS":
		check := newCommandCheck(a, source, record, statement, at)
		check.checkDataTableOptions()
		check.commit()
	case "CALL", "CALLF", "JUMP", "TRYCALL", "TRYCALLF", "TRYJUMP", "TRYCCALL", "TRYCJUMP",
		"RETURNFORM", "CALLFORM", "CALLFORMF", "JUMPFORM", "GOTOFORM", "TRYCALLFORM", "TRYCALLFORMF",
		"TRYJUMPFORM", "TRYGOTOFORM", "TRYCCALLFORM", "TRYCCALLFORMF", "TRYCJUMPFORM", "TRYCGOTOFORM":
		if rest == "" {
			operand := "function name"
			if statement.Command == "RETURNFORM" {
				operand = "formatted return expression"
			} else if strings.Contains(statement.Command, "GOTO") {
				operand = "label name"
			}
			add(statement.Command + " requires a " + operand)
		} else if statement.Command != "RETURNFORM" && strings.Contains(statement.Command, "FORM") {
			target, ok := statementFormTarget(source.IR, record)
			parts := source.IR.FormParts(target.Parts)
			if !ok || len(parts) == 0 {
				operand := "function name"
				if strings.Contains(statement.Command, "GOTO") {
					operand = "label name"
				}
				add(statement.Command + " requires a " + operand)
			} else if target.Ambiguous {
				for _, part := range parts {
					if part.Expression == 0 {
						continue
					}
					operand, exists := source.IR.Operand(part.Expression)
					if exists && !operand.Parsed() && a.invalidFormattedTargetPart(source.IR.Text(operand.Text), part.Numeric) {
						add(statement.Command + " has an invalid formatted target expression")
						break
					}
				}
			}
		}
	case "GOTO", "TRYGOTO", "TRYCGOTO":
		if statement.Target == "" {
			add(statement.Command + " requires a label name")
		}
	case "CASE":
		if rest == "" {
			add("CASE requires at least one value")
		} else if firstFieldEqual(rest, "IS") && !validCaseIS(rest) {
			add("CASE IS requires a comparator and expression")
		}
	case "REF", "REFBYNAME":
		a.checkRefCommand(source, record, statement, at)
	}
}

func (a *Checker) unimplementedVariableCommand(source model.SourceFile, record model.StatementRecord, statement model.Statement) bool {
	args := semanticOperandSources(source, record, statement.Operands)
	switch statement.Command {
	case "LOADVAR":
		return a.unimplementedLoadVar(args)
	case "SAVEVAR":
		return a.unimplementedSaveVar(args)
	case "REF", "REFBYNAME":
		if a.customBuiltin(statement.Command) {
			return false
		}
		return a.unimplementedRef(args, statement.Command)
	}
	return false
}

func (a *Checker) unimplementedLoadVar(args []string) bool {
	if len(args) == 0 || model.TrimSyntaxSpace(args[0], model.DefaultSyntaxPolicy()) == "" {
		return false
	}
	value := a.argument(args[0])
	return !value.ValueKnown || value.ValueString
}

func (a *Checker) unimplementedSaveVar(args []string) bool {
	if len(args) < 3 || omittedArguments(args) || !a.saveVarStrings(args) {
		return false
	}
	seen := map[string]bool{}
	for _, value := range args[2:] {
		if !a.savableGlobal(value, seen) {
			return false
		}
	}
	return true
}

func (a *Checker) saveVarStrings(args []string) bool {
	for i := range 2 {
		value := a.argument(args[i])
		if value.ValueKnown && !value.ValueString {
			return false
		}
	}
	return true
}

func (a *Checker) savableGlobal(value string, seen map[string]bool) bool {
	argument := a.argument(value)
	if !semanticVariable(argument) || argument.Local {
		return false
	}
	name := a.names.Variable(argument.Actual.Name)
	if seen[name] {
		return false
	}
	if global := a.host.Variable(a.function, name); global.Status == LookupKnown {
		if global.Global && global.Count == 1 && !global.Declaration.Character && !global.Declaration.Constant {
			seen[name] = true
			return true
		}
	}
	if spec, ok := contracts.SystemVariable(name); ok && spec.Storage == contracts.VariableGlobal && spec.Writable && !spec.Constant {
		seen[name] = true
		return true
	}
	return false
}

func (a *Checker) unimplementedRef(args []string, command string) bool {
	if len(args) != 2 || omittedArguments(args) {
		return false
	}
	ref := a.argument(args[0])
	refDecl, known := a.argumentDeclaration(ref)
	if !ref.Local || ref.Actual.Kind != model.ActualName || !known || !refDecl.Ref {
		return false
	}
	second := a.argument(args[1])
	if command == "REFBYNAME" {
		return !second.ValueKnown || second.ValueString
	}
	return semanticVariable(second)
}

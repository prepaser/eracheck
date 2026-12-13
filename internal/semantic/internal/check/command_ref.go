package check

import (
	"github.com/prepaser/eracheck/internal/model"
)

func (a *Checker) checkRefCommand(source model.SourceFile, record model.StatementRecord, statement model.Statement, at model.Location) {
	args := semanticOperandSources(source, record, statement.Operands)
	add := func(message string) {
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{At: at, Code: "ERA156", Message: message})
	}
	if len(args) != 2 || omittedArguments(args) {
		add(statement.Command + " requires exactly two arguments")
		return
	}
	first, refDecl, refKnown, ok := a.refTarget(args[0])
	if !ok {
		add(statement.Command + " first argument must be a bare reference name")
		return
	}
	if refKnown && !refDecl.Ref {
		add(statement.Command + " first argument must be declared REF")
	}
	if statement.Command == "REFBYNAME" {
		a.checkRefByName(args[1], first, refDecl, refKnown, add)
		return
	}
	a.checkRefSource(args[1], first, refDecl, refKnown, add)
}

func (a *Checker) refTarget(source string) (model.Argument, model.ValueDeclaration, bool, bool) {
	argument := a.argument(source)
	if !argument.Parsed || argument.Actual.Kind != model.ActualName {
		return argument, model.ValueDeclaration{}, false, false
	}
	declaration, known := a.argumentDeclaration(argument)
	if !known {
		declaration, known = a.generatedSystemDeclaration(argument.Actual.Name)
		if !known {
			if reason := a.generatedReferenceReason(argument.Actual.Name); reason != "" {
				return argument, model.ValueDeclaration{}, true, true
			}
		}
	}
	return argument, declaration, known, true
}

func (a *Checker) checkRefByName(source string, first model.Argument, refDecl model.ValueDeclaration, refKnown bool, add func(string)) {
	if argument := a.argument(source); argument.ValueKnown && !argument.ValueString {
		add("REFBYNAME second argument must be a string expression")
		return
	}
	literal, literalKnown := semanticStringLiteral(source)
	if !literalKnown {
		return
	}
	if !first.Local || !refKnown {
		return
	}
	if sourceDecl, known := a.referenceSourceDeclaration(literal); known {
		if sourceDecl.Character {
			add("REFBYNAME second argument cannot reference a character variable")
			return
		}
		if refDecl.String != sourceDecl.String || semanticRank(refDecl.Dimensions) != semanticRank(sourceDecl.Dimensions) {
			add("REFBYNAME source type or rank does not match its reference")
		}
		return
	}
	if reason := a.generatedReferenceReason(literal); reason != "" {
		add("REFBYNAME second argument " + reason)
	}
}

func (a *Checker) checkRefSource(source string, first model.Argument, refDecl model.ValueDeclaration, refKnown bool, add func(string)) {
	second := a.argument(source)
	if !semanticVariable(second) {
		add("REF second argument must be a variable or function name")
		return
	}
	srcDecl, srcKnown := a.referenceSourceDeclaration(second.Actual.Name)
	if srcKnown && srcDecl.Character {
		add("REF second argument cannot reference a character variable")
		return
	}
	if first.Local && refKnown && srcKnown && (refDecl.String != srcDecl.String || semanticRank(refDecl.Dimensions) != semanticRank(srcDecl.Dimensions)) {
		add("REF source type or rank does not match its reference")
		return
	}
	if !srcKnown {
		if reason := a.generatedReferenceReason(second.Actual.Name); reason != "" {
			add("REF second argument " + reason)
		}
	}
}

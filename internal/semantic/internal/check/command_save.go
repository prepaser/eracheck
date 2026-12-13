package check

import (
	"fmt"
	"math"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func (a *Checker) checkSaveCommand(source model.SourceFile, record model.StatementRecord, statement model.Statement, at model.Location) {
	args := semanticOperandSources(source, record, statement.Operands)
	switch statement.Command {
	case "SAVEDATA":
		a.checkSaveData(trimSaveArguments(args), at)
	case "SAVECHARA":
		a.checkSaveChara(args, at)
	case "SAVEVAR":
		a.checkSaveVar(args, at)
	}
}

func trimSaveArguments(args []string) []string {
	if len(args) > 0 && model.TrimSyntaxSpace(args[len(args)-1], model.DefaultSyntaxPolicy()) == "" {
		return args[:len(args)-1]
	}
	return args
}

func (a *Checker) saveIssue(at model.Location, code, message string) {
	a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{At: at, Code: code, Message: message})
}

func (a *Checker) checkSaveData(args []string, at model.Location) {
	if len(args) < 2 {
		a.saveIssue(at, "ERA156", "SAVEDATA requires a numeric slot and a string description")
		return
	}
	if len(args) > 2 {
		a.saveIssue(at, "ERA192", "SAVEDATA ignores arguments after its second argument")
		args = args[:2]
	}
	if omittedArguments(args) {
		a.saveIssue(at, "ERA156", "SAVEDATA arguments cannot be omitted")
		return
	}
	a.checkSaveDataSlot(args[0], at)
	a.checkSaveDataDescription(args[1], at)
}

func (a *Checker) checkSaveDataSlot(source string, at model.Location) {
	if value := a.argument(source); value.ValueKnown && value.ValueString {
		a.saveIssue(at, "ERA156", "SAVEDATA slot must be numeric")
	} else if value, known := a.integer(source); known && (value < 0 || int64(value) > math.MaxInt32) {
		a.saveIssue(at, "ERA156", "SAVEDATA slot is outside 0..2147483647")
	}
}

func (a *Checker) checkSaveDataDescription(source string, at model.Location) {
	if value := a.argument(source); value.ValueKnown && !value.ValueString {
		a.saveIssue(at, "ERA156", "SAVEDATA description must be a string expression")
	} else if value, known := semanticStringLiteral(source); known && strings.ContainsRune(value, '\n') {
		a.saveIssue(at, "ERA156", "SAVEDATA description cannot contain a newline")
	}
}

func (a *Checker) checkSaveChara(args []string, at model.Location) {
	if len(args) < 3 || omittedArguments(args) {
		a.saveIssue(at, "ERA156", "SAVECHARA requires a filename, description, and at least one character index")
		return
	}
	a.checkSaveStrings(args, at, "SAVECHARA")
	a.checkSaveCharaFilename(args[0], at)
	seen := map[int]int{}
	for i, source := range args[2:] {
		a.checkSaveCharaIndex(source, i+3, seen, at)
	}
}

func (a *Checker) checkSaveStrings(args []string, at model.Location, command string) {
	for i := range 2 {
		if value := a.argument(args[i]); value.ValueKnown && !value.ValueString {
			a.saveIssue(at, "ERA156", fmt.Sprintf("%s argument %d must be a string expression", command, i+1))
		}
	}
}

func (a *Checker) checkSaveCharaFilename(source string, at model.Location) {
	value, known := semanticStringLiteral(source)
	if !known {
		return
	}
	if value == "" {
		a.saveIssue(at, "ERA156", "SAVECHARA filename cannot be empty")
	} else if invalidDataFilename(value) {
		a.saveIssue(at, "ERA156", "SAVECHARA filename contains a character forbidden by the runtime")
	}
}

func (a *Checker) checkSaveCharaIndex(source string, index int, seen map[int]int, at model.Location) {
	if value := a.argument(source); value.ValueKnown && value.ValueString {
		a.saveIssue(at, "ERA156", fmt.Sprintf("SAVECHARA argument %d must be numeric", index))
		return
	}
	value, known := a.integer(source)
	if !known {
		return
	}
	if value < 0 || value >= math.MaxInt32 {
		a.saveIssue(at, "ERA156", fmt.Sprintf("SAVECHARA argument %d is outside the character-index range", index))
	} else if old, duplicate := seen[value]; duplicate {
		a.saveIssue(at, "ERA156", fmt.Sprintf("SAVECHARA character index %d repeats argument %d", value, old))
	} else {
		seen[value] = index
	}
}

func (a *Checker) checkSaveVar(args []string, at model.Location) {
	if len(args) < 3 || omittedArguments(args) {
		a.saveIssue(at, "ERA156", "SAVEVAR requires a filename, description, and at least one variable")
		return
	}
	a.checkSaveStrings(args, at, "SAVEVAR")
	seen := map[string]int{}
	for i, source := range args[2:] {
		a.checkSaveVarArgument(source, i+3, seen, at)
	}
}

func (a *Checker) checkSaveVarArgument(source string, index int, seen map[string]int, at model.Location) {
	argument := a.argument(source)
	if !semanticVariable(argument) {
		a.saveIssue(at, "ERA156", fmt.Sprintf("SAVEVAR argument %d must be a savable variable", index))
		return
	}
	if argument.Local {
		a.saveIssue(at, "ERA156", fmt.Sprintf("SAVEVAR argument %d cannot be a function-local variable", index))
		return
	}
	name := a.names.Variable(argument.Actual.Name)
	if declaration, known := a.argumentDeclaration(argument); known {
		switch {
		case declaration.Character:
			a.saveIssue(at, "ERA156", fmt.Sprintf("SAVEVAR argument %d cannot be a character variable", index))
			return
		case declaration.Constant:
			a.saveIssue(at, "ERA156", fmt.Sprintf("SAVEVAR argument %d cannot be a CONST variable", index))
			return
		case declaration.Ref:
			a.saveIssue(at, "ERA156", fmt.Sprintf("SAVEVAR argument %d cannot be a REF variable", index))
			return
		}
	} else if spec, system := contracts.SystemVariable(name); system {
		if spec.Storage != contracts.VariableGlobal || !spec.Writable || spec.Constant {
			a.saveIssue(at, "ERA156", fmt.Sprintf("SAVEVAR argument %d must be a savable variable", index))
			return
		}
	}
	if old, duplicate := seen[name]; duplicate {
		a.saveIssue(at, "ERA187", fmt.Sprintf("SAVEVAR variable %q repeats argument %d", name, old))
	} else {
		seen[name] = index
	}
}

func invalidDataFilename(value string) bool {
	return strings.IndexFunc(value, func(r rune) bool {
		return r < ' ' || strings.ContainsRune(`<>:"/\|?*`, r)
	}) >= 0
}

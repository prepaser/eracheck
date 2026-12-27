package check

import (
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

const (
	commandArgumentsCannotBeOmitted = " arguments cannot be omitted"
	commandIgnoresAfterFirst        = " ignores arguments after its first argument"
	commandRequiresNumeric          = " requires a numeric expression"
	commandRequiresString           = " requires a string expression"
	commandArgumentMustBeNumeric    = "%s argument %d must be numeric"
)

type commandCheck struct {
	a           *Checker
	at          model.Location
	cmd         string
	rest        string
	raw         []string
	trimmed     []string
	delta       []model.DiagnosticCandidate
	statementID model.StatementID
}

func newCommandCheck(a *Checker, source model.SourceFile, record model.StatementRecord, statement model.Statement, at model.Location) *commandCheck {
	raw := semanticOperandSources(source, record, statement.Operands)
	if a.config.Engine != "emuera-1824" {
		switch statement.Command {
		case "HTML_PRINT", "HTML_PRINT_ISLAND", "PLAYSOUND":
			raw = model.PrintValueOperands(statement.Operands, model.DefaultSyntaxPolicy())
		}
	}
	return &commandCheck{
		a: a, at: at, cmd: statement.Command, rest: model.TrimSyntaxSpace(statement.Operands, model.DefaultSyntaxPolicy()),
		raw: raw, trimmed: trimTrailingOmitted(raw),
	}
}

func (c *commandCheck) add(code, message string) {
	c.delta = append(c.delta, model.DiagnosticCandidate{At: c.at, Code: code, Message: message})
}

func (c *commandCheck) addArrayBound(message string, mask uint64, stage int) {
	c.addArrayBoundAfterAccess(message, mask, stage, false)
}

func (c *commandCheck) addArrayAccessBound(message string, mask uint64, stage int) {
	c.addArrayBoundAfterAccess(message, mask, stage, true)
}

func (c *commandCheck) addArrayBoundAfterAccess(message string, mask uint64, stage int, accessesArray bool) {
	if c.dynamicArrayBounds() {
		return
	}
	declaration, known := c.dynamicArrayDeclaration()
	character := accessesArray && known && declaration.Character
	simple := c.variable(c.raw[0]) && c.argument(c.raw[0]).Actual.Kind == model.ActualName
	if character {
		simple = false
	}
	for i, arg := range c.raw[1:] {
		if c.cmd == "ARRAYSORT" && i == 0 {
			continue
		}
		if _, ok := model.ParseIntLiteral(arg); ok {
			continue
		}
		if _, err := strconv.ParseInt(strings.TrimSpace(arg), 0, 64); err == nil {
			continue
		}
		if _, ok := semanticStringLiteral(arg); !ok {
			simple = false
			break
		}
	}
	if simple {
		c.add("ERA156", message)
		return
	}
	c.a.result.RuntimeChecks = append(c.a.result.RuntimeChecks, model.RuntimeDiagnostic{
		Statement: c.statementID, Candidate: model.DiagnosticCandidate{At: c.at, Code: "ERA156", Message: message},
		ArgumentGuard: model.ArgumentGuardArrayCommand, GuardBuiltin: c.cmd,
		GuardOperands: model.GuardOperands{Mask: mask, Index: stage}, ArrayCharacter: character, Suppressed: true,
	})
}

func (c *commandCheck) argument(value string) model.Argument { return c.a.argument(value) }

func (c *commandCheck) declaration(value string) (model.ValueDeclaration, bool) {
	return c.a.argumentDeclaration(c.argument(value))
}

func (c *commandCheck) variable(value string) bool { return semanticVariable(c.argument(value)) }

func (c *commandCheck) typeOf(value string) (bool, bool) {
	argument := c.argument(value)
	return argument.ValueString, argument.ValueKnown
}

func (c *commandCheck) constant(value string) (int, bool) {
	return c.a.integer(value)
}

func (c *commandCheck) commit() { c.a.result.Candidates = append(c.a.result.Candidates, c.delta...) }

func trimTrailingOmitted(arguments []string) []string {
	if len(arguments) > 0 && model.TrimSyntaxSpace(arguments[len(arguments)-1], model.DefaultSyntaxPolicy()) == "" {
		return arguments[:len(arguments)-1]
	}
	return arguments
}

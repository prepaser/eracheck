package check

import (
	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func (c *commandCheck) dynamicArrayDeclaration() (model.ValueDeclaration, bool) {
	declaration, known := c.declaration(c.trimmed[0])
	if known {
		return declaration, true
	}
	name := c.argument(c.trimmed[0]).Actual.Name
	if name == "" || c.a.unknownConditionalVariable(name) {
		return model.ValueDeclaration{}, false
	}
	declaration, _, known = contracts.SystemVariableDeclaration(c.a.names.Variable(name))
	return declaration, known
}

func (c *commandCheck) dynamicArrayBounds() bool {
	minimum, maximum := 3, 3
	switch c.cmd {
	case "ARRAYSORT":
		minimum, maximum = 2, 4
		if len(c.trimmed) >= 2 && !c.a.sortDivisionOrder(c.trimmed[1]) {
			return false
		}
	case "ARRAYSHIFT":
		maximum = 5
	case "VARSET":
		maximum = 4
	case "ARRAYREMOVE":
	default:
		return false
	}
	if len(c.trimmed) < minimum || omittedArguments(c.trimmed[:min(len(c.trimmed), maximum)]) || !c.variable(c.trimmed[0]) {
		return false
	}
	declaration, known := c.dynamicArrayDeclaration()
	if !known || declaration.Constant || declaration.UnknownArray || len(declaration.Dimensions) != 1 {
		return false
	}
	for i, argument := range c.trimmed[:min(len(c.trimmed), maximum)] {
		if i == 0 || c.cmd == "ARRAYSORT" && i == 1 {
			continue
		}
		if c.cmd == "VARSET" && i == 1 {
			continue
		}
		if _, literal := semanticStringLiteral(argument); literal {
			continue
		}
		if _, known := c.constant(argument); !known {
			return true
		}
	}
	return false
}

func (c *commandCheck) addDynamicArrayBounds() {
	if !c.dynamicArrayBounds() || len(c.trimmed) == 0 || !c.variable(c.trimmed[0]) {
		return
	}
	declaration, known := c.dynamicArrayDeclaration()
	if !known || declaration.Constant || declaration.UnknownArray || len(declaration.Dimensions) != 1 {
		return
	}
	code := "ERA156"
	if c.cmd == "VARSET" {
		code = "ERA138"
		for _, bound := range c.trimmed[2:min(len(c.trimmed), 4)] {
			if value, known := c.constant(bound); known && (int32(value) < 0 || int64(int32(value)) > int64(declaration.Dimensions[0])) {
				return
			}
		}
	}
	c.a.result.RuntimeChecks = append(c.a.result.RuntimeChecks, model.RuntimeDiagnostic{
		Statement:           c.statementID,
		Candidate:           model.DiagnosticCandidate{At: c.at, Code: code, Message: c.cmd + " argument is outside its valid range"},
		ArgumentGuard:       model.ArgumentGuardArrayCommand,
		GuardBuiltin:        c.cmd,
		ArrayLimit:          declaration.Dimensions[0],
		ArrayCommandDynamic: true,
		ArrayString:         declaration.String,
		ArrayCharacter:      declaration.Character,
		Suppressed:          true,
	})
}

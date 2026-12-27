package check

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func stringOutputCommand(command string) bool {
	switch contracts.ExecutionFor(command).Operation {
	case contracts.OpPrintString, contracts.OpPrintForms:
		return true
	}
	return false
}

func (a *Checker) checkPrintStringCommand(source model.SourceFile, record model.StatementRecord, statement model.Statement, at model.Location) {
	c := newCommandCheck(a, source, record, statement, at)
	if len(c.trimmed) == 0 || strings.TrimSpace(c.trimmed[0]) == "" {
		c.add("ERA156", c.cmd+commandRequiresString)
	} else if stringValue, known := c.typeOf(c.trimmed[0]); known && !stringValue {
		c.add("ERA156", c.cmd+commandRequiresString)
	}
	c.commit()
}

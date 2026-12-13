package ir

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func RawTextCommand(st SyntaxStatement) bool {
	return rawTextCommandName(st.Command)
}

func rawTextCommandName(command string) bool {
	execution := contracts.ExecutionFor(command)
	return execution.RawText || execution.Operation == contracts.OpUnknown && (strings.HasPrefix(command, "PRINT") || strings.HasPrefix(command, "DEBUGPRINT"))
}

func RawFormStringCommand(command string) bool {
	execution := contracts.ExecutionFor(command)
	return execution.RawForm || execution.Operation == contracts.OpUnknown && (strings.HasPrefix(command, "PRINT") || strings.HasPrefix(command, "DEBUGPRINT")) && strings.Contains(command, "FORM") && !strings.Contains(command, "FORMS")
}

func RawAssignment(st SyntaxStatement) bool {
	eq := AssignmentEqual(st.Text)
	if eq < 0 {
		return false
	}
	left := TrimSourceSpace(st.Text[:eq])
	return !strings.HasSuffix(left, "'")
}

func AssignmentStatement(st SyntaxStatement) bool {
	first, ok := st.LeadingToken()
	if !ok || first.Kind != model.TokenWord {
		return false
	}
	eq := AssignmentEqual(st.Text)
	if eq < 0 {
		return false
	}
	left := TrimSourceSpace(st.Text[:eq])
	if !strings.HasPrefix(left, first.Text) {
		return false
	}
	rest := TrimSourceSpace(left[len(first.Text):])
	return rest == "" || strings.ContainsRune(":'+-*/%&|^<>", rune(rest[0]))
}

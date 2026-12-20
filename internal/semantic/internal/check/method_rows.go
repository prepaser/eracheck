package check

import (
	"fmt"

	"github.com/prepaser/eracheck/internal/model"
)

func (a *Checker) checkBuiltinRowContract(ref model.ExpressionReference, name string) {
	count := len(ref.Arguments)
	if !validRowShape(name, count) {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("built-in method %q has an invalid row argument shape", ref.Target))
		return
	}
	a.checkRowValueTypes(ref, name, count)
	if a.checkFixedRowContract(ref, name, count) {
		return
	}
	start := rowStart(name)
	for i := start; i < count; i += 2 {
		if value, known := methodString(ref, i); known && value == "id" {
			a.methodIssue(ref, "ERA212", name+" cannot assign the reserved id column")
			return
		}
	}
}

func (a *Checker) checkRowValueTypes(ref model.ExpressionReference, name string, count int) {
	for index, argument := range ref.Arguments {
		if name == "DT_ROW_ADD" && count == 4 && (index == 1 || index == 2) ||
			name == "DT_ROW_SET" && count == 5 && (index == 2 || index == 3) {
			continue
		}
		wantString, known := false, false
		switch {
		case index == 0:
			wantString, known = true, true
		case name == "DT_ROW_SET" && index == 1:
			wantString, known = false, true
		case name == "DT_ROW_ADD" && count == 4 && index == 3,
			name == "DT_ROW_SET" && count == 5 && index == 4:
			wantString, known = false, true
		case name == "DT_ROW_ADD" && index%2 == 1,
			name == "DT_ROW_SET" && index >= 2 && index%2 == 0:
			wantString, known = true, true
		}
		if known && argument.ValueKnown && argument.ValueString != wantString {
			a.methodIssueReason(ref, "ERA178", fmt.Sprintf("argument %d for built-in method %q has the wrong value type", index+1, ref.Target), model.DiagnosticMethodType)
		}
	}
}

func validRowShape(name string, count int) bool {
	return name == "DT_ROW_ADD" && (count == 4 || count >= 1 && count%2 == 1) || name == "DT_ROW_SET" && (count == 5 || count >= 2 && count%2 == 0)
}

func (a *Checker) checkFixedRowContract(ref model.ExpressionReference, name string, count int) bool {
	text := true
	if name == "DT_ROW_ADD" && count == 4 {
		a.checkBuiltinRefArgument(ref, 1, &text, 1)
		a.checkBuiltinRefArgument(ref, 2, nil, 1)
		return true
	}
	if name == "DT_ROW_SET" && count == 5 {
		a.checkBuiltinRefArgument(ref, 2, &text, 1)
		a.checkBuiltinRefArgument(ref, 3, nil, 1)
		return true
	}
	return false
}

func rowStart(name string) int {
	if name == "DT_ROW_SET" {
		return 2
	}
	return 1
}

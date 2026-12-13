package main

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	kernel "github.com/prepaser/eracheck/internal/proofkernel/contracts"
)

func TestExecutionClassifications(t *testing.T) {
	static := " CALL CALLF JUMP TRYCALL TRYCALLF TRYJUMP TRYCCALL TRYCJUMP "
	forms := " CALLFORM CALLFORMF JUMPFORM TRYCALLFORM TRYCALLFORMF TRYCCALLFORM TRYJUMPFORM TRYCJUMPFORM "
	partial := " IF ELSEIF ELSE ENDIF SELECTCASE CASE CASEELSE ENDSELECT FOR NEXT REPEAT REND WHILE WEND DO LOOP SIF DATA DATAFORM DATALIST ENDLIST ENDDATA STRDATA NOSKIP ENDNOSKIP TRYCCALL TRYCCALLFORM TRYCGOTO TRYCGOTOFORM TRYCJUMP TRYCJUMPFORM CATCH ENDCATCH TRYCALLLIST TRYJUMPLIST TRYGOTOLIST FUNC ENDFUNC "
	condition := " IF ELSEIF SELECTCASE WHILE REPEAT LOOP SIF "
	forced := " IF SIF ELSEIF SELECTCASE CASE LOOP CALLSHARP CALL CALLFORM CALLF CALLFORMF TRYCALL TRYCALLFORM TRYCCALL TRYCCALLFORM TRYCALLF TRYCALLFORMF JUMP JUMPFORM TRYJUMP TRYJUMPFORM TRYCJUMP TRYCJUMPFORM GOTO GOTOFORM TRYGOTO TRYGOTOFORM TRYCGOTO TRYCGOTOFORM "
	contains := func(list, name string) bool { return strings.Contains(list, " "+name+" ") }
	for _, spec := range contracts.BuiltinSpecs() {
		name := spec.Name
		a, b := contracts.ExecutionFor(name), kernel.ExecutionFor(name)
		if int(a.Input) != int(b.Input) || int(a.Numeric) != int(b.Numeric) || int(a.Call) != int(b.Call) || a.OptionalCall != b.OptionalCall || a.ConditionalCall != b.ConditionalCall || a.TargetExpression != b.TargetExpression || a.TailCall != b.TailCall || a.Condition != b.Condition || a.Partial != b.Partial || a.ForceConstruction != b.ForceConstruction || a.ReduceConstruction != b.ReduceConstruction || a.RawText != b.RawText || a.RawForm != b.RawForm || a.SummaryStructural != b.SummaryStructural {
			t.Errorf("%s: execution tables diverge", name)
		}
		print := strings.HasPrefix(name, "PRINT") || strings.HasPrefix(name, "DEBUGPRINT")
		rawForm := contains(" DATAFORM DRAWLINEFORM ENCODETOUNI GOTOFORM TRYGOTOFORM TRYCGOTOFORM PUTFORM REMOVEBGIMAGE REUSELASTLINE RETURNFORM SETBGIMAGE STRLENFORM STRLENFORMU THROW ", name) || print && strings.Contains(name, "FORM") && !strings.Contains(name, "FORMS")
		rawText := print || rawForm || contains(" CUSTOMDRAWLINE DATA DATALIST STRLEN STRLENU ", name)
		if a.RawText != rawText || a.RawForm != rawForm {
			t.Errorf("%s: raw text %v form %v", name, a.RawText, a.RawForm)
		}

		structural := contains(" IF ELSEIF ELSE ENDIF SIF SELECTCASE CASE CASEELSE ENDSELECT FOR NEXT WHILE WEND REPEAT REND DO LOOP BREAK CONTINUE DATA ENDDATA DATALIST ENDLIST FUNC ENDFUNC CATCH ENDCATCH TRYCALLLIST TRYJUMPLIST TRYGOTOLIST RETURN RETURNF RETURNFORM THROW QUIT FORCE_QUIT QUIT_AND_RESTART FORCE_QUIT_AND_RESTART LOADDATA BEGIN FORCE_BEGIN RESTART GOTO GOTOFORM TRYGOTO TRYCGOTO TRYGOTOFORM TRYCGOTOFORM ", name)
		if a.SummaryStructural != structural {
			t.Errorf("%s: summary structural %v", name, a.SummaryStructural)
		}

		input := contracts.InputNone
		if a.Operation == contracts.OpInput {
			switch {
			case strings.HasPrefix(name, "T") && strings.HasSuffix(name, "S"):
				input = contracts.InputTimedString
			case strings.HasPrefix(name, "T"):
				input = contracts.InputTimedNumber
			case strings.HasSuffix(name, "S"):
				input = contracts.InputString
			default:
				input = contracts.InputNumber
			}
		}
		if a.Input != input {
			t.Errorf("%s: wrong input kind %v", name, a.Input)
		}

		if (a.Call == contracts.CallStatic) != contains(static, name) || (a.Call == contracts.CallForm) != contains(forms, name) {
			t.Errorf("%s: call kind %v", name, a.Call)
		}
		if a.Partial != (contains(partial, name) || strings.HasPrefix(name, "PRINTDATA")) || a.Condition != contains(condition, name) {
			t.Errorf("%s: partial %v condition %v", name, a.Partial, a.Condition)
		}
		reduced := name == "PRINTV" || name == "THROW" || name == "ENCODETOUNI" || name == "DATAFORM" || name == "PRINTPLAINFORM" || strings.HasPrefix(name, "PRINTFORM") || strings.HasPrefix(name, "DEBUGPRINTFORM")
		if a.ForceConstruction != contains(forced, name) || a.ReduceConstruction != reduced || a.LoadTimeConstruction(false) != contains(forced, name) || a.LoadTimeConstruction(true) != (contains(forced, name) || reduced) {
			t.Errorf("%s: load construction %v", name, a)
		}
	}
}

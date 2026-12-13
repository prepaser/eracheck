package integration

import (
	"fmt"
	"strings"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

type concreteGuardedRangeCase struct {
	name                     string
	start, end, step         int
	guardOffset, indexOffset int
	regionMin, regionMax     int
	arraySize                int
	wantFault                bool
	ifForm                   bool
}

func TestConcreteGuardedRangeOracleStopsAtFirstFault(t *testing.T) {
	cases := []concreteGuardedRangeCase{
		{name: "safe", start: 1, end: 5, step: 1, regionMin: 1, regionMax: 3, arraySize: 4},
		{name: "first fault", start: 0, end: 4, step: 1, regionMin: 0, regionMax: 3, indexOffset: -1, arraySize: 4, wantFault: true},
		{name: "late fault", start: 1, end: 5, step: 1, regionMin: 1, regionMax: 4, arraySize: 3, wantFault: true},
		{name: "negative step", start: 4, end: 0, step: -1, regionMin: 1, regionMax: 3, arraySize: 4},
		{name: "positive guard offset", start: 0, end: 4, step: 1, guardOffset: 1, regionMin: 1, regionMax: 4, arraySize: 4},
		{name: "negative guard offset", start: 1, end: 5, step: 1, guardOffset: -1, regionMin: 1, regionMax: 4, arraySize: 4, wantFault: true},
		{name: "different call and index offsets", start: 0, end: 4, step: 1, guardOffset: 1, indexOffset: 4, regionMin: 1, regionMax: 4, arraySize: 4, wantFault: true},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			want := concreteGuardedRangeFault(test)
			if want != test.wantFault {
				t.Fatalf("oracle setup fault=%v want=%v", want, test.wantFault)
			}
			source := concreteGuardedRangeSource(test)
			result := analyzeSource(t, source, model.Config{})
			assertNoUnexpectedErrors(t, result)
			got := countDiagnostics(result.Diagnostics, "ERA164") != 0
			if got != want {
				t.Fatalf("ERA164=%v want=%v: %+v", got, want, result.Diagnostics)
			}
		})
	}
}

func concreteGuardedRangeSource(test concreteGuardedRangeCase) string {
	command := "SIF"
	end := ""
	if test.ifForm {
		command, end = "IF", "\nENDIF"
	}
	return fmt.Sprintf(`@MAIN
#DIM ITEM_VALUES,%d
#DIM USER_COUNT
FOR LOCAL,%d,%d,%d
%s ITEM_LABEL(LOCAL %+d) != "" && ITEM_VALUES:(LOCAL %+d)
USER_COUNT = 1%s
NEXT
@ITEM_LABEL(ARG)
#FUNCTIONS
SELECTCASE ARG
CASE %d TO %d
RETURNF "item"
CASEELSE
RETURNF ""
ENDSELECT
`, test.arraySize, test.start, test.end, test.step, command, test.guardOffset, test.indexOffset, end, test.regionMin, test.regionMax)
}

func concreteGuardedRangeFault(test concreteGuardedRangeCase) bool {
	if test.step == 0 || test.step > 0 && test.start >= test.end || test.step < 0 && test.start <= test.end {
		return false
	}
	for value := test.start; ; value += test.step {
		call := value + test.guardOffset
		if call >= test.regionMin && call <= test.regionMax {
			index := value + test.indexOffset
			if index < 0 || index >= test.arraySize {
				return true
			}
		}
		if test.step > 0 {
			if value+test.step >= test.end {
				return false
			}
		} else if value+test.step <= test.end {
			return false
		}
	}
}

func TestConcreteGuardedRangeOracleSIFAndIF(t *testing.T) {
	base := concreteGuardedRangeCase{start: 1, end: 5, step: 1, regionMin: 1, regionMax: 4, arraySize: 3, wantFault: true}
	for _, ifForm := range []bool{false, true} {
		base.ifForm = ifForm
		result := analyzeSource(t, concreteGuardedRangeSource(base), model.Config{})
		assertNoUnexpectedErrors(t, result)
		if got := countDiagnostics(result.Diagnostics, "ERA164") != 0; got != concreteGuardedRangeFault(base) {
			t.Fatalf("IF=%v: ERA164=%v want=%v: %+v", ifForm, got, concreteGuardedRangeFault(base), result.Diagnostics)
		}
	}
}

func TestConcreteShortCircuitOracleKeepsDivisionDiagnostics(t *testing.T) {
	cases := []struct {
		expression string
		want       bool
	}{
		{"(1/USER_Z)&&0", true},
		{"(1/USER_Z)||1", true},
		{"0&&(1/USER_Z)", false},
		{"1||(1/USER_Z)", false},
		{"1 ? (1/USER_Z) # 0", true},
		{"0 ? (1/USER_Z) # 0", false},
	}
	for _, test := range cases {
		t.Run(test.expression, func(t *testing.T) {
			result := analyzeSource(t, "@MAIN\n#DIM USER_COUNT\n#DIM USER_Z\nUSER_Z = 0\nUSER_COUNT = "+test.expression+"\n", model.Config{})
			if test.want {
				assertNoUnexpectedErrors(t, result, "ERA146")
			} else {
				assertNoUnexpectedErrors(t, result)
			}
			if got := countDiagnostics(result.Diagnostics, "ERA146") != 0; got != test.want {
				t.Fatalf("ERA146=%v want=%v: %+v", got, test.want, result.Diagnostics)
			}
		})
	}
}

func TestConcreteGuardedRangeOracleUnknownStatesStaySilent(t *testing.T) {
	for _, body := range []string{
		"SIF UNKNOWN(LOCAL) != \"\" && ITEM_VALUES:LOCAL\nPRINTL guarded",
		"LOCAL++\nITEM_VALUES:LOCAL = 0",
		"SIF 0 && ITEM_VALUES:LOCAL\nPRINTL guarded",
		"VALUE = 0 ? ITEM_VALUES:LOCAL # 0",
	} {
		source := "@MAIN\n#DIM ITEM_VALUES,3\n#DIM VALUE\nFOR LOCAL,-1,4\n" + body + "\nNEXT\nRETURN\n@UNKNOWN(ARG)\n#FUNCTIONS\nRETURNF RAND:2 ? \"\" # \"x\"\n"
		result := analyzeSource(t, source, model.Config{})
		assertNoUnexpectedErrors(t, result)
		if got := countDiagnostics(result.Diagnostics, "ERA164"); got != 0 {
			t.Fatalf("body %q produced ERA164=%d: %+v", body, got, result.Diagnostics)
		}
	}
	result := analyzeSource(t, `@MAIN
#DIM USER_VALUES,1
CALL WORK,USER_VALUES
RETURN
@WORK(USER_ALIAS)
#DIM REF USER_ALIAS,0
#DIM ITEM_VALUES,3
FOR USER_ALIAS,-1,4
USER_ALIAS = USER_ALIAS
ITEM_VALUES:USER_ALIAS = 0
NEXT
RETURN
`, model.Config{})
	assertNoUnexpectedErrors(t, result)
	if got := countDiagnostics(result.Diagnostics, "ERA164"); got != 0 {
		t.Fatalf("REF alias produced ERA164=%d: %+v", got, result.Diagnostics)
	}
	control := analyzeSource(t, "@MAIN\n#DIM ITEM_VALUES,3\nFOR LOCAL,-1,4\nITEM_VALUES:LOCAL=0\nNEXT\nRETURN\n", model.Config{})
	assertNoUnexpectedErrors(t, control, "ERA164")
	if !hasDiagnostic(control, "ERA164", 4) {
		t.Fatalf("direct range control was not certified: %+v", control.Diagnostics)
	}
}

func TestReturnRegionDoesNotCertifyPastFailedPrefix(t *testing.T) {
	for _, test := range []struct {
		expr  string
		fault bool
	}{
		{"(1 / USER_Z) && 0", true},
		{"(1 % USER_Z) || 1", true},
		{"1 ? (1 / USER_Z) # 0", true},
		{"0 && (1 / USER_Z)", false},
		{"1 || (1 / USER_Z)", false},
		{"0 ? (1 / USER_Z) # 0", false},
	} {
		for _, late := range []bool{false, true} {
			name := fmt.Sprintf("%s/late=%v", test.expr, late)
			t.Run(name, func(t *testing.T) {
				fixture := concreteGuardedRangeCase{start: 1, end: 5, step: 1, regionMin: 1, regionMax: 4, arraySize: 1}
				if late {
					fixture.arraySize = 3
				}
				source := strings.Replace(concreteGuardedRangeSource(fixture), "SIF ", "USER_Z = 0\nUSER_COUNT = "+test.expr+"\nSIF ", 1)
				source = strings.Replace(source, "#DIM USER_COUNT", "#DIM USER_COUNT\n#DIM USER_Z", 1)
				result := analyzeSource(t, source, model.Config{})
				if test.fault {
					assertNoUnexpectedErrors(t, result, "ERA146")
				} else {
					assertNoUnexpectedErrors(t, result)
				}
				if got := countDiagnostics(result.Diagnostics, "ERA164") != 0; got == test.fault {
					t.Fatalf("ERA164=%v after prefix fault=%v: %+v", got, test.fault, result.Diagnostics)
				}
				if got := countDiagnostics(result.Diagnostics, "ERA146") != 0; got != test.fault {
					t.Fatalf("ERA146=%v, fault=%v: %+v", got, test.fault, result.Diagnostics)
				}
			})
		}
	}
}

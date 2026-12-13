package integration

import (
	"fmt"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestDataTableAutomaticNamesAndEventOccurrences(t *testing.T) {
	for _, tc := range []struct {
		name, setup string
		size        int
		line        int
		want        bool
	}{
		{"blank", `DT_COLUMN_ADD "d","",1`, 1, 6, true},
		{"two blank names", "DT_COLUMN_ADD \"d\",\"\",1\nDT_COLUMN_ADD \"d\",\"\",1", 2, 7, true},
		{"blank after explicit default name", "DT_COLUMN_ADD \"d\",\"Column1\",1\nDT_COLUMN_ADD \"d\",\"\",1", 2, 7, true},
		{"explicit default after blank", "DT_COLUMN_ADD \"d\",\"\",1\nDT_COLUMN_ADD \"d\",\"Column1\",1", 2, 7, false},
		{"distinct name after blank", "DT_COLUMN_ADD \"d\",\"\",1\nDT_COLUMN_ADD \"d\",\"OTHER\",1", 2, 7, true},
	} {
		for _, extra := range []string{"", "@EVENTCOMEND\nRETURN\n", "@EVENTCOMEND\n#DIMS USER_OUT,1\nRETURN\n"} {
			t.Run(tc.name+fmt.Sprint(len(extra)), func(t *testing.T) {
				source := fmt.Sprintf("@EVENTCOMEND\n#DIMS USER_OUT,%d\nDT_RELEASE \"d\"\nDT_CREATE \"d\"\n%s\nDT_COLUMN_NAMES \"d\",USER_OUT\nRETURN\n%s", tc.size, tc.setup, extra)
				result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
				if got := hasDiagnostic(result, "ERA178", tc.line); got != tc.want {
					t.Fatalf("overflow = %t, want %t: %+v", got, tc.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestDataTableTrackedType(t *testing.T) {
	for _, tc := range []struct {
		name, prefix, typ string
		want              bool
	}{
		{"numeric invalid", "USER_N=0", "USER_N", true},
		{"numeric valid", "USER_N=1", "USER_N", false},
		{"computed invalid", "USER_N=0", "ABS(USER_N)", true},
		{"string invalid", "USER_S '= \"bogus\"", "USER_S", true},
		{"string valid", "USER_S '= \"int64\"", "USER_S", false},
		{"string constant", "", "USER_CONST", true},
		{"duplicate column", "USER_N=0\nDT_COLUMN_ADD \"d\",\"X\",1", "USER_N", false},
		{"missing table", "USER_N=0\nDT_RELEASE \"d\"", "USER_N", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_N\n#DIMS USER_S\n#DIMS CONST USER_CONST=\"bogus\"\nDT_RELEASE \"d\"\nDT_CREATE \"d\"\n" + tc.prefix + "\nDT_COLUMN_ADD \"d\",\"X\"," + tc.typ + "\nRETURN\n"
			line := 8 + strings.Count(tc.prefix, "\n")
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			if got := hasDiagnostic(result, "ERA178", line); got != tc.want {
				t.Fatalf("type error = %t, want %t: %+v", got, tc.want, result.Diagnostics)
			}
		})
	}
}

func TestDataTableDeferredOutputSelector(t *testing.T) {
	for _, selector := range []string{"++USER_Z", "USER_Z++", "--USER_Z", "USER_Z--"} {
		for _, size := range []int{1, 2} {
			t.Run(selector+fmt.Sprint(size), func(t *testing.T) {
				source := fmt.Sprintf("@MAIN\n#DIM USER_Z\n#DIMS USER_A,%d\nUSER_Z=0\nDT_RELEASE \"d\"\nDT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"ONE\",1\nDT_COLUMN_NAMES \"d\",USER_A:(%s)\nPRINTV 1/USER_Z\nRETURN\n", size, selector)
				result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
				if got := hasDiagnostic(result, "ERA178", 8); got != (size == 1) {
					t.Errorf("overflow = %t, want %t: %+v", got, size == 1, result.Diagnostics)
				}
				if size == 2 && !hasDiagnostic(result, "ERA146", 9) {
					t.Errorf("selector mutated USER_Z: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestDataTableUnicodeColumnCollisions(t *testing.T) {
	for _, test := range []struct {
		first, second string
		want          bool
	}{
		{"名", "NAME", true},
		{"label-space", "labelspace", true},
		{"İD", "ID", false},
		{"名", "名", false},
	} {
		t.Run(test.first+"/"+test.second, func(t *testing.T) {
			source := "@MAIN\n#DIMS USER_OUT,2\nDT_RELEASE \"d\"\nDT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"" + test.first + "\",1\nDT_COLUMN_ADD \"d\",\"" + test.second + "\",1\nDT_COLUMN_NAMES \"d\",USER_OUT\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			if got := hasDiagnostic(result, "ERA178", 7); got != test.want {
				t.Fatalf("overflow = %t, want %t: %+v", got, test.want, result.Diagnostics)
			}
		})
	}
}

func TestDataTableDefiniteOverflowStopsLaterValidation(t *testing.T) {
	for _, tc := range []struct {
		name, first, second string
		firstError          bool
		secondError         bool
	}{
		{"overflow before overflow", `DT_COLUMN_NAMES "d",USER_A`, `DT_COLUMN_NAMES "d",USER_B`, true, false},
		{"safe before overflow", `DT_COLUMN_NAMES "d",USER_OK`, `DT_COLUMN_NAMES "d",USER_B`, false, true},
		{"overflow before type", `DT_COLUMN_NAMES "d",USER_A`, `DT_COLUMN_ADD "d","SECOND",0`, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := "@MAIN\n#DIMS USER_A,1\n#DIMS USER_B,1\n#DIMS USER_OK,4\nDT_RELEASE \"d\"\nDT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"FIRST\",1\n" + tc.first + "\n" + tc.second + "\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			if got := hasDiagnostic(result, "ERA178", 8); got != tc.firstError {
				t.Errorf("first error = %t, want %t: %+v", got, tc.firstError, result.Diagnostics)
			}
			if got := hasDiagnostic(result, "ERA178", 9); got != tc.secondError {
				t.Errorf("second error = %t, want %t: %+v", got, tc.secondError, result.Diagnostics)
			}
		})
	}
}

func TestDataTableDuplicateEventsUseTheirOwnDeclarations(t *testing.T) {
	source := "@EVENTCOMEND\n#DIMS USER_OUT,1\nDT_RELEASE \"d\"\nDT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"COL\",1\nDT_COLUMN_NAMES \"d\",USER_OUT\nRETURN\n@EVENTCOMEND\n#DIMS USER_OUT,2\nDT_RELEASE \"d\"\nDT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"COL\",1\nDT_COLUMN_NAMES \"d\",USER_OUT\nRETURN\n"
	result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
	if !hasDiagnostic(result, "ERA178", 6) || hasDiagnostic(result, "ERA178", 13) {
		t.Fatalf("event declarations were confused: %+v", result.Diagnostics)
	}
}

package analyzer

import (
	"strings"
	"testing"
)

func TestLoopAndCaseFailureOrder(t *testing.T) {
	for _, test := range []struct {
		name, body, failed string
	}{
		{"loop fault", "USER_Z=0\nDO\nPRINTL body\nLOOP 1/USER_Z", "LOOP 1/USER_Z"},
		{"loop completes", "USER_Z=1\nDO\nPRINTL body\nLOOP 0/USER_Z", "PRINTV 1/USER_L"},
		{"case reached upper", "USER_Z=0\nSELECTCASE 0\nCASE 0 TO 1/USER_Z\nPRINTL body\nENDSELECT", "CASE 0 TO 1/USER_Z"},
		{"case skipped upper", "USER_Z=0\nSELECTCASE 0\nCASE 1 TO 1/USER_Z\nPRINTL body\nENDSELECT", "PRINTV 1/USER_L"},
		{"case earlier match", "USER_Z=0\nSELECTCASE 0\nCASE 0,1/USER_Z\nPRINTL body\nENDSELECT", "PRINTV 1/USER_L"},
		{"case earlier miss", "USER_Z=0\nSELECTCASE 0\nCASE 1,1/USER_Z\nPRINTL body\nENDSELECT", "CASE 1,1/USER_Z"},
		{"case comparison", "USER_Z=0\nSELECTCASE 0\nCASE IS > 1/USER_Z\nPRINTL body\nENDSELECT", "CASE IS > 1/USER_Z"},
		{"case unknown earlier clause", "USER_Z=0\nSELECTCASE 0\nCASE RAND:2,1/USER_Z\nPRINTL body\nENDSELECT", "PRINTV 1/USER_L"},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_Z\n#DIM USER_L\nSKIPDISP 0\n" + test.body + "\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
			line := 0
			for index, text := range strings.Split(source, "\n") {
				if text == test.failed {
					line = index + 1
				}
			}
			result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			var lines []int
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA146" {
					lines = append(lines, diagnostic.Line)
				}
			}
			if len(lines) != 1 || lines[0] != line {
				t.Fatalf("ERA146 lines = %v, want %d", lines, line)
			}
		})
	}
}

func TestForCounterWriteBeforeEnd(t *testing.T) {
	for _, test := range []struct {
		name, setup, loop, code string
		failedAtLoop            bool
	}{
		{"scalar counter", "USER_Z=1", "FOR USER_Z,0,1/USER_Z", "ERA146", true},
		{"mutating selector", "USER_Z=1", "FOR USER_A:(--USER_Z),0,1/USER_Z", "ERA146", true},
		{"safe selector", "USER_Z=0", "FOR USER_A:(++USER_Z),0,1/USER_Z", "ERA146", false},
		{"invalid index", "USER_Z=0\nUSER_I=4", "FOR USER_A:USER_I,0,1/USER_Z", "ERA138", true},
		{"valid index", "USER_Z=0\nUSER_I=0", "FOR USER_A:USER_I,0,1/USER_Z", "ERA146", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_Z\n#DIM USER_I\n#DIM USER_L\n#DIM USER_A,4\nSKIPDISP 0\n" + test.setup + "\n" + test.loop + "\nBREAK\nNEXT\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
			loopLine, tailLine := 0, 0
			for index, text := range strings.Split(source, "\n") {
				if text == test.loop {
					loopLine = index + 1
				}
				if text == "PRINTV 1/USER_L" {
					tailLine = index + 1
				}
			}
			result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			var got []string
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA146" || diagnostic.Code == "ERA138" {
					got = append(got, diagnostic.Code)
					if test.failedAtLoop && diagnostic.Line != loopLine || !test.failedAtLoop && diagnostic.Line != tailLine {
						t.Fatalf("unexpected diagnostic: %+v", diagnostic)
					}
				}
			}
			if len(got) != 1 || got[0] != test.code {
				t.Fatalf("diagnostics = %v, want %s", got, test.code)
			}
		})
	}
}

func TestWhileConditionIncrementRetainsExitState(t *testing.T) {
	for _, condition := range []string{"++USER_Z", "USER_Z++"} {
		body := "WHILE " + condition + "\nBREAK\nWEND"
		source := "@MAIN\n#DIM USER_Z\nUSER_Z=-1\nSKIPDISP 0\n" + body + "\nPRINTV 1/USER_Z\nRETURN\n"
		result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
		found := false
		for _, diagnostic := range result.Diagnostics {
			found = found || diagnostic.Code == "ERA146" && diagnostic.Line == 8
		}
		if !found {
			t.Fatalf("%s exit state lost: %+v", condition, result.Diagnostics)
		}
	}
}

func TestDoConditionIncrementRetainsExitState(t *testing.T) {
	for _, test := range []struct {
		initial, condition string
		wantDivision       bool
	}{
		{"-1", "++USER_Z", true},
		{"0", "USER_Z++", false},
		{"-1", "USER_Z++", false},
	} {
		source := "@MAIN\n#DIM USER_Z\nUSER_Z=" + test.initial + "\nSKIPDISP 0\nDO\nPRINTL body\nLOOP " + test.condition + "\nPRINTV 1/USER_Z\nRETURN\n"
		result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
		found := false
		for _, diagnostic := range result.Diagnostics {
			found = found || diagnostic.Code == "ERA146" && diagnostic.Line == 8
		}
		if found != test.wantDivision {
			t.Fatalf("%s from %s: zero division = %t, want %t", test.condition, test.initial, found, test.wantDivision)
		}
	}
}

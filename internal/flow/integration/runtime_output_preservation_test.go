package integration

import "testing"

func TestOutputPreservationFlowBoundaries(t *testing.T) {
	for _, test := range []struct {
		name   string
		source string
		line   int
		want   bool
	}{
		{"raw print keeps RESULT", "@MAIN\nRESULT = 1\nPRINTL text\nIF RESULT != 1\nPRINTL dead\nENDIF\n", 4, true},
		{"formatted wait keeps character fact", "@MAIN\nDELALLCHARA\nADDVOIDCHARA\nTARGET = 0\nCFLAG:TARGET:0 = 1\nPRINTFORMW {ABS(1)}\nIF CFLAG:TARGET:0 != 1\nPRINTL dead\nENDIF\n", 7, true},
		{"formatted string output does not keep character fact", "@MAIN\nDELALLCHARA\nADDVOIDCHARA\nTARGET = 0\nCFLAG:TARGET:0 = 1\nPRINTFORMS \"text\"\nIF CFLAG:TARGET:0 != 1\nPRINTL dead\nENDIF\n", 7, false},
		{"embedded target mutation does not keep character fact", "@M\n#FUNCTION\nTARGET = 1\nRETURNF 0\n@MAIN\nDELALLCHARA\nADDVOIDCHARA\nTARGET = 0\nCFLAG:TARGET:0 = 1\nPRINTFORMW {M()}\nIF CFLAG:TARGET:0 != 1\nPRINTL dead\nENDIF\n", 11, false},
		{"embedded character mutation does not keep character fact", "@M\n#FUNCTION\nCFLAG:TARGET:0 = 2\nRETURNF 0\n@MAIN\nDELALLCHARA\nADDVOIDCHARA\nTARGET = 0\nCFLAG:TARGET:0 = 1\nPRINTFORMW {M()}\nIF CFLAG:TARGET:0 != 1\nPRINTL dead\nENDIF\n", 11, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, audit := analyzeAllAudits(t, test.source)
			assertNoUnexpectedErrors(t, result)
			if got := era200Lines(result)[test.line]; got != test.want {
				t.Fatalf("ERA200 at output boundary = %v, want %v: %+v; suppressed: %+v", got, test.want, result.Diagnostics, audit.LineageSuppressions)
			}
		})
	}
}

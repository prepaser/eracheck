package analysis

import (
	"strings"
	"testing"
)

func TestMetadataHTMLStringLinesWidthReachability(t *testing.T) {
	for _, test := range []struct {
		name, expression  string
		fault, headerOnly bool
	}{
		{"empty", `GETNUM(ITEMPRICE,"KEY",HTML_STRINGLINES("",1/0))`, false, false},
		{"nonempty", `GETNUM(ITEMPRICE,"KEY",HTML_STRINGLINES("x",1/0))`, true, false},
		{"length", `GETNUM(ITEMPRICE,"KEY",HTML_STRINGLEN("",1/0))`, true, false},
		{"substring", `GETNUM(ITEMPRICE,"KEY",STRLENS(HTML_SUBSTRING("",1/0)))`, true, false},
		{"ordinary restructuring", `HTML_STRINGLINES("",1/0)`, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if !test.headerOnly {
				result := analyzeCleanInitialValueFiles(t, map[string]string{
					"main.erb": "@MAIN\n#DIM USER_N = " + test.expression + "\nRETURN\n",
				})
				if test.fault {
					if len(result.Candidates) != 1 || result.Candidates[0].Code != "ERA170" || result.Candidates[0].At.Line != 2 || !strings.Contains(result.Candidates[0].Message, "division or remainder by zero") {
						t.Fatalf("initializer division fault missing: %#v", result.Candidates)
					}
				} else if len(result.Candidates) != 0 {
					t.Fatalf("initializer unexpectedly rejected: %#v", result.Candidates)
				}
			}
			header := analyzeCleanInitialValueFiles(t, map[string]string{
				"main.erb": "@F(ARG=" + test.expression + ")\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
			})
			if test.fault {
				if len(header.Candidates) != 1 || header.Candidates[0].Code != "ERA176" || header.Candidates[0].At.Line != 1 || !strings.Contains(header.Candidates[0].Message, "division or remainder by zero") {
					t.Fatalf("default division fault missing: %#v", header.Candidates)
				}
			} else if len(header.Candidates) != 0 {
				t.Fatalf("default unexpectedly rejected: %#v", header.Candidates)
			}
		})
	}
}

func TestMetadataEmptyHTMLStringLinesPreservesLoaderValue(t *testing.T) {
	for _, test := range []struct {
		divisor string
		fault   bool
	}{{"USER_X", true}, {"USER_X-1", false}} {
		t.Run(test.divisor, func(t *testing.T) {
			result := analyzeCleanInitialValueFiles(t, map[string]string{
				"global.erh": "#DIM USER_X = 0\n",
				"main.erb":   "@F1(ARG=GETNUM(ITEMPRICE,\"KEY\",HTML_STRINGLINES(\"\",++USER_X)))\n#FUNCTION\nRETURNF ARG\n@F2(ARG=GETNUM(ITEMPRICE,\"KEY\",1/(" + test.divisor + ")))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
			})
			if test.fault {
				if len(result.Candidates) != 1 || result.Candidates[0].Code != "ERA176" || result.Candidates[0].At.Line != 4 || !strings.Contains(result.Candidates[0].Message, "division or remainder by zero") {
					t.Fatalf("header division fault missing: %#v", result.Candidates)
				}
			} else if len(result.Candidates) != 0 {
				t.Fatalf("valid header rejected: %#v", result.Candidates)
			}
		})
	}
}

func TestGlobalInitializerMutationsDoNotRetainEarlierValues(t *testing.T) {
	for _, initializer := range []string{`GETNUM(ITEMPRICE,"KEY",++USER_X)`, `GETNUM(ITEMPRICE,"KEY",SETVAR("USER_X",1))`} {
		t.Run(initializer, func(t *testing.T) {
			result := analyzeCleanInitialValueFiles(t, map[string]string{
				"global.erh": "#DIM USER_X = 0\n#DIM USER_N = " + initializer + "\n",
				"main.erb":   "@F(ARG=GETNUM(ITEMPRICE,\"KEY\",1/USER_X))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
			})
			if len(result.Candidates) != 0 {
				t.Fatalf("declaration mutation retained an exact initial value: %#v", result.Candidates)
			}
		})
	}
	control := analyzeCleanInitialValueFiles(t, map[string]string{
		"global.erh": "#DIM USER_X = 0\n#DIM USER_N = GETNUM(ITEMPRICE,\"KEY\",0)\n",
		"main.erb":   "@F(ARG=GETNUM(ITEMPRICE,\"KEY\",1/USER_X))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if len(control.Candidates) != 1 || control.Candidates[0].Code != "ERA176" || control.Candidates[0].At.Line != 1 || !strings.Contains(control.Candidates[0].Message, "division or remainder by zero") {
		t.Fatalf("unchanged declaration value lost its diagnostic: %#v", control.Candidates)
	}
	system := analyzeCleanInitialValueFiles(t, map[string]string{
		"global.erh": "#DIM USER_N = GETNUM(ITEMPRICE,\"KEY\",++RESULT)\n",
		"main.erb":   "@F(ARG=GETNUM(ITEMPRICE,\"KEY\",1/RESULT))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if len(system.Candidates) != 0 {
		t.Fatalf("declaration mutation restored implicit system zero: %#v", system.Candidates)
	}
}

func TestNestedMetadataRestructuringDoesNotPublishSingleVisitState(t *testing.T) {
	for _, call := range []string{`GETNUM(ITEMPRICE,ERDNAME(ITEMPRICE,GETNUM(ITEMPRICE,"KEY",++USER_X)))`, `getnum(ITEMPRICE,erdname(ITEMPRICE,getnum(ITEMPRICE,"KEY",++USER_X)))`} {
		result := analyzeInitialValueFiles(t, map[string]string{
			"global.erh": "#DIM USER_X = 0\n",
			"main.erb":   "@F1(ARG=" + call + ")\n#FUNCTION\nRETURNF ARG\n@F2(ARG=GETNUM(ITEMPRICE,\"KEY\",1/(USER_X-1)))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
		})
		if hasInitialValueCandidate(result, "ERA176", 4) {
			t.Fatalf("nested restructuring published a single-visit value: %#v", result.Candidates)
		}
	}
}

func TestMetadataDataTableSelectionDoesNotRetainInitialResult(t *testing.T) {
	for _, setup := range []string{"DT_CREATE(\"d\")", "DT_RELEASE(\"d\")"} {
		t.Run(setup, func(t *testing.T) {
			result := analyzeInitialValueFiles(t, map[string]string{
				"main.erb": "@F1(ARG=GETNUM(ITEMPRICE,\"KEY\"," + setup + "))\n#FUNCTION\nRETURNF ARG\n@F2(ARG=GETNUM(ITEMPRICE,\"KEY\",DT_ROW_ADD(\"d\")))\n#FUNCTION\nRETURNF ARG\n@F3(ARG=GETNUM(ITEMPRICE,\"KEY\",DT_SELECT(\"d\")))\n#FUNCTION\nRETURNF ARG\n@F4(ARG=GETNUM(ITEMPRICE,\"KEY\",1/RESULT))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
			})
			want := setup == "DT_RELEASE(\"d\")"
			if got := hasInitialValueCandidate(result, "ERA176", 10); got != want {
				t.Fatalf("post-selection RESULT fault = %v, want %v: %#v", got, want, result.Candidates)
			}
		})
	}
}

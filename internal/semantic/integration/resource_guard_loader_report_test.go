package integration

import (
	"strings"
	"testing"
)

func TestMissingResourceGuardsDoNotReplayDependentWrites(t *testing.T) {
	tests := []struct {
		name   string
		call   string
		second string
		third  string
	}{
		{
			name:   "dt-cell-set",
			call:   `DT_CELL_SET("missing",++USER_X,"column","value",++USER_Y)`,
			second: "1/(USER_X-1)",
			third:  "1/(USER_Y-1)",
		},
		{
			name:   "map-set",
			call:   `MAP_SET("missing",TOSTR(++USER_X),"value")`,
			second: "1/(USER_X-1)",
		},
		{
			name:   "graphics-set-color",
			call:   `GSETCOLOR(0,++USER_X,0,0)`,
			second: "1/(USER_X-1)",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			main := "@F1(ARG=GETNUM(ITEMPRICE,\"KEY\"," + test.call + "))\n#FUNCTION\nRETURNF ARG\n"
			main += "@F2(ARG=GETNUM(ITEMPRICE,\"KEY\"," + test.second + "))\n#FUNCTION\nRETURNF ARG\n"
			if test.third != "" {
				main += "@F3(ARG=GETNUM(ITEMPRICE,\"KEY\"," + test.third + "))\n#FUNCTION\nRETURNF ARG\n"
			}
			main += "@MAIN\nRETURN\n"
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
				"global.erh": "#DIM USER_X = 0\n#DIM USER_Y = 0\n",
				"main.erb":   main,
			})
			for _, candidate := range result.Candidates {
				if candidate.Code != "ERA176" || !strings.Contains(candidate.Message, "division or remainder by zero") {
					continue
				}
				if candidate.At.Line >= 4 {
					t.Fatalf("missing resource replayed a dependent write: %#v", result.Candidates)
				}
			}
		})
	}
}

func TestMissingResourceGuardReverseDivisorsRemainDiagnosable(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_X = 0\n#DIM USER_Y = 0\n",
		"main.erb":   "@F1(ARG=GETNUM(ITEMPRICE,\"KEY\",DT_CELL_SET(\"missing\",++USER_X,\"column\",\"value\",++USER_Y)))\n#FUNCTION\nRETURNF ARG\n@F2(ARG=GETNUM(ITEMPRICE,\"KEY\",1/USER_X))\n#FUNCTION\nRETURNF ARG\n@F3(ARG=GETNUM(ITEMPRICE,\"KEY\",1/USER_Y))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	count := 0
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA176" && strings.Contains(candidate.Message, "division or remainder by zero") && candidate.At.Line >= 4 {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("missing resource hid real zero divisors: count=%d candidates=%#v", count, result.Candidates)
	}
}

func TestConditionalResourceCreationDoesNotCertifyDependentWrites(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_X = 0\n",
		"main.erb":   "[IF_FEATURE]\n@CREATE(ARG=GETNUM(ITEMPRICE,\"KEY\",GCREATE(0,10,10)))\n#FUNCTION\nRETURNF ARG\n[ENDIF]\n@USE(ARG=GETNUM(ITEMPRICE,\"KEY\",GSETCOLOR(0,++USER_X,0,0)))\n#FUNCTION\nRETURNF ARG\n@F2(ARG=GETNUM(ITEMPRICE,\"KEY\",1/(USER_X-1)))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA176" && strings.Contains(candidate.Message, "division or remainder by zero") && candidate.At.Line >= 9 {
			t.Fatalf("conditional resource creation certified a dependent write: %#v", result.Candidates)
		}
	}
}

func TestDefiniteResourceCreationChecksLaterMetadataArguments(t *testing.T) {
	tests := []struct {
		name   string
		create string
		probe  string
	}{
		{name: "map", create: `MAP_CREATE("m")`, probe: `MAP_HAS("m",TOSTR(1/0))`},
		{name: "map-fromxml", create: `MAP_CREATE("m")`, probe: `MAP_FROMXML("m",TOSTR(1/0))`},
		{name: "datatable", create: `DT_CREATE("t")`, probe: `DT_NOCASE("t",1/0)`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeMetadataDefault(t, "emuera-em", "@F1(ARG=GETNUM(ITEMPRICE,\"KEY\", "+test.create+"))\n#FUNCTION\nRETURNF ARG\n@F2(ARG=GETNUM(ITEMPRICE,\"KEY\", "+test.probe+"))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n")
			for _, candidate := range result.Candidates {
				if candidate.Code == "ERA176" && strings.Contains(candidate.Message, "division or remainder by zero") && candidate.At.Line == 4 {
					return
				}
			}
			t.Fatalf("definite resource creation hid later metadata fault: %#v", result.Candidates)
		})
	}
}

func TestSkippedResourceCreationDoesNotCertifyLaterMetadata(t *testing.T) {
	result := analyzeMetadataDefault(t, "emuera-em", "@F1(ARG=GETNUM(ITEMPRICE,\"KEY\", 0 && MAP_CREATE(\"m\")))\n#FUNCTION\nRETURNF ARG\n@F2(ARG=GETNUM(ITEMPRICE,\"KEY\", MAP_HAS(\"m\",TOSTR(1/0))))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n")
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA176" && strings.Contains(candidate.Message, "division or remainder by zero") && candidate.At.Line == 4 {
			t.Fatalf("skipped resource creation certified later metadata: %#v", result.Candidates)
		}
	}
}

func TestMissingResourceSkipsNestedResourceMutation(t *testing.T) {
	result := analyzeMetadataDefault(t, "emuera-em", "@F1(ARG=GETNUM(ITEMPRICE,\"KEY\", MAP_HAS(\"missing\",TOSTR(MAP_CREATE(\"m\")))))\n#FUNCTION\nRETURNF ARG\n@F2(ARG=GETNUM(ITEMPRICE,\"KEY\", MAP_HAS(\"m\",TOSTR(1/0))))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n")
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA176" && strings.Contains(candidate.Message, "division or remainder by zero") && candidate.At.Line == 4 {
			t.Fatalf("nested skipped resource mutation changed later state: %#v", result.Candidates)
		}
	}
}

func TestResourceEffectsStopAfterShortCircuitAndFault(t *testing.T) {
	tests := []struct {
		name  string
		first string
	}{
		{name: "nand", first: `0 !& MAP_CREATE("m")`},
		{name: "fault", first: `(1/0) + MAP_CREATE("m")`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeMetadataDefault(t, "emuera-em", "@F1(ARG=GETNUM(ITEMPRICE,\"KEY\", "+test.first+"))\n#FUNCTION\nRETURNF ARG\n@F2(ARG=GETNUM(ITEMPRICE,\"KEY\", MAP_HAS(\"m\",TOSTR(1/0))))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n")
			for _, candidate := range result.Candidates {
				if candidate.Code == "ERA176" && strings.Contains(candidate.Message, "division or remainder by zero") && candidate.At.Line == 4 {
					t.Fatalf("unexecuted resource creation changed later state: %#v", result.Candidates)
				}
			}
		})
	}
}

func TestPresentDataTableSkipsUnusableCellValue(t *testing.T) {
	result := analyzeMetadataDefault(t, "emuera-em", "@F1(ARG=GETNUM(ITEMPRICE,\"KEY\", DT_CREATE(\"t\")))\n#FUNCTION\nRETURNF ARG\n@F2(ARG=GETNUM(ITEMPRICE,\"KEY\", DT_CELL_SET(\"t\",0,\"missing\",1/0)))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n")
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA176" && strings.Contains(candidate.Message, "division or remainder by zero") && candidate.At.Line == 4 {
			t.Fatalf("unusable data-table cell value was evaluated: %#v", result.Candidates)
		}
	}
}

func TestPresentDataTableSkipsRowValuesAfterMissingRowOrColumn(t *testing.T) {
	for _, call := range []string{
		`DT_ROW_SET("t",0,"missing",1/0)`,
		`DT_ROW_ADD("t","missing",1/0)`,
	} {
		t.Run(call, func(t *testing.T) {
			result := analyzeMetadataDefault(t, "emuera-em", "@F1(ARG=GETNUM(ITEMPRICE,\"KEY\", DT_CREATE(\"t\")))\n#FUNCTION\nRETURNF ARG\n@F2(ARG=GETNUM(ITEMPRICE,\"KEY\", "+call+"))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n")
			for _, candidate := range result.Candidates {
				if candidate.Code == "ERA176" && strings.Contains(candidate.Message, "division or remainder by zero") && candidate.At.Line == 4 {
					t.Fatalf("unusable data-table row value was evaluated: %#v", result.Candidates)
				}
			}
		})
	}
}

package integration

import (
	"strings"
	"testing"
)

func TestMethodConstructionFirstFailure(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			result := analyzeSemanticFiles(t, engine, map[string]string{
				"main.erb":      "@MAIN\n#DIM USER_X\nUSER_X=1\nPRINTV STRCOUNT(TOSTR(1/0),\"[\")\nPRINTV STRCOUNT(TOSTR(1),\"[\")\nPRINTV GETBIT(USER_X,64),1/0\nPRINTV GETBIT(1,64),1/0\nPRINTV 1/0,GETBIT(1,64)\nPRINTV 1/0+GETBIT(1,64)\nRETURN\n",
				"emuera.config": "ReduceArgumentOnLoad:NO\nReduce arguments on load:NO\n",
			})
			got := map[int][]string{}
			for _, check := range result.RuntimeChecks {
				if check.Candidate.Code == "ERA146" || check.Candidate.Code == "ERA178" {
					got[check.Candidate.At.Line] = append(got[check.Candidate.At.Line], check.Candidate.Code+":"+check.Candidate.Message)
				}
			}
			for _, candidate := range result.Candidates {
				if candidate.Code == "ERA146" || candidate.Code == "ERA178" {
					got[candidate.At.Line] = append(got[candidate.At.Line], candidate.Code+":"+candidate.Message)
				}
			}
			contains := func(line int, value string) bool {
				for _, diagnostic := range got[line] {
					if strings.Contains(diagnostic, value) {
						return true
					}
				}
				return false
			}
			if !contains(4, "ERA146") || contains(4, "regular expression") || !contains(5, "regular expression") {
				t.Fatalf("nested construction frontier: %#v", got)
			}
			if engine == "emuera-em" && (!contains(6, "ERA146") || contains(6, "GETBIT") || contains(7, "ERA146") || !contains(7, "GETBIT")) {
				t.Fatalf("print construction frontier: %#v", got)
			}
			if engine == "emuera-em" && (!contains(8, "ERA146") || contains(8, "GETBIT")) {
				t.Fatalf("later construction call: %#v", got)
			}
			if engine == "emuera-em" && (!contains(9, "ERA146") || contains(9, "GETBIT")) {
				t.Fatalf("later construction call in expression: %#v", got)
			}
		})
	}
}

func TestLegacyReplaceConstructionFirstFailure(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-1824", map[string]string{
		"main.erb": "@MAIN\nPRINTS REPLACE(\"x\",\"[\",TOSTR(UNICODEBYTE(\"\")))\nPRINTS REPLACE(\"x\",\"[\",\"safe\")\nRETURN\n",
	})
	var regex, empty [4]bool
	for _, check := range result.RuntimeChecks {
		line := check.Candidate.At.Line
		if line >= 0 && line < len(regex) {
			regex[line] = regex[line] || strings.Contains(check.Candidate.Message, "regular expression")
			empty[line] = empty[line] || strings.Contains(check.Candidate.Message, "empty")
		}
	}
	for _, candidate := range result.Candidates {
		if candidate.At.Line >= 0 && candidate.At.Line < len(regex) {
			regex[candidate.At.Line] = regex[candidate.At.Line] || strings.Contains(candidate.Message, "regular expression")
			empty[candidate.At.Line] = empty[candidate.At.Line] || strings.Contains(candidate.Message, "empty")
		}
	}
	if regex[2] || !empty[2] || !regex[3] {
		t.Fatalf("regex=%v empty=%v: %+v", regex, empty, result)
	}
}

func TestInvalidBuiltinShapeBlocksChildValue(t *testing.T) {
	for _, tc := range []struct{ engine, invalid, valid string }{
		{"emuera-1824", `GETNUM(USER_A,TOSTR(UNICODEBYTE("")),0)`, `GETNUM(USER_A,TOSTR(UNICODEBYTE("")))`},
		{"emuera-em", `GETNUM(USER_A,TOSTR(UNICODEBYTE("")),0,0)`, `GETNUM(USER_A,TOSTR(UNICODEBYTE("")),0)`},
		{"common", `GETNUM(USER_A,TOSTR(UNICODEBYTE("")),0,0)`, `GETNUM(USER_A,TOSTR(UNICODEBYTE("")))`},
	} {
		t.Run(tc.engine, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_A,3\nPRINTV " + tc.invalid + "\nPRINTV " + tc.valid + "\nRETURN\n"
			result := analyzeSemanticFiles(t, tc.engine, map[string]string{"main.erb": source})
			shape, invalid, valid := false, false, false
			for _, candidate := range result.Candidates {
				shape = shape || candidate.At.Line == 3 && candidate.Code == "ERA178" && strings.Contains(candidate.Message, "GETNUM")
			}
			for _, check := range result.RuntimeChecks {
				invalid = invalid || check.Candidate.At.Line == 3 && strings.Contains(check.Candidate.Message, "UNICODEBYTE")
				valid = valid || check.Candidate.At.Line == 4 && strings.Contains(check.Candidate.Message, "UNICODEBYTE")
			}
			if !shape || invalid || !valid {
				t.Fatalf("shape=%t invalid child=%t valid child=%t candidates=%+v checks=%+v", shape, invalid, valid, result.Candidates, result.RuntimeChecks)
			}
		})
	}
}

func TestConstructionMethodFailuresStopLaterValueChecks(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct{ expression, first, absent string }{
			{`SQRT(-1),GETBIT(1,64)`, "SQRT", "GETBIT"},
			{`SQRT(-1)+LOG(0)`, "SQRT", "LOG"},
			{`UNICODEBYTE(""),SQRT(-1)`, "UNICODEBYTE", "SQRT"},
			{`CONVERT(1/0,3)`, "ERA146", "CONVERT"},
			{`CONVERT(UNICODEBYTE(""),3)`, "UNICODEBYTE", "CONVERT"},
		} {
			t.Run(engine+"/"+tc.expression, func(t *testing.T) {
				source := "@MAIN\nPRINTV " + tc.expression + "\nRETURN\n"
				result := analyzeSemanticFiles(t, engine, map[string]string{"main.erb": source, "emuera.config": "ReduceArgumentOnLoad:NO\nReduce arguments on load:NO\n"})
				if engine == "common" && tc.expression == `SQRT(-1),GETBIT(1,64)` {
					if len(result.RuntimeChecks) != 0 {
						t.Fatalf("different engine failures must remain unknown: %+v", result.RuntimeChecks)
					}
					return
				}
				firstName, laterName := tc.first, tc.absent
				if engine == "emuera-1824" && tc.expression == `SQRT(-1),GETBIT(1,64)` {
					firstName, laterName = "GETBIT", "SQRT"
				}
				first, later := false, false
				for _, check := range result.RuntimeChecks {
					first = first || check.Candidate.Code == firstName || strings.Contains(check.Candidate.Message, firstName)
					later = later || strings.Contains(check.Candidate.Message, laterName)
				}
				for _, candidate := range result.Candidates {
					first = first || candidate.Code == firstName || strings.Contains(candidate.Message, firstName)
					later = later || strings.Contains(candidate.Message, laterName)
				}
				if !first || later {
					t.Fatalf("first=%t later=%t checks=%+v candidates=%+v", first, later, result.RuntimeChecks, result.Candidates)
				}
			})
		}
	}
}

func TestConstructionFailurePreservesEarlierWarning(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		source := "@MAIN\nPRINTV UNICODEBYTE(UNICODE(0)),UNICODE(0)\nRETURN\n"
		result := analyzeSemanticFiles(t, engine, map[string]string{"main.erb": source})
		warnings, errors := 0, 0
		for _, check := range result.RuntimeChecks {
			if check.Candidate.Code == "ERA196" {
				warnings++
			}
			if check.Candidate.Code == "ERA178" && strings.Contains(check.Candidate.Message, "UNICODEBYTE") {
				errors++
			}
		}
		for _, candidate := range result.Candidates {
			if candidate.Code == "ERA196" {
				warnings++
			}
			if candidate.Code == "ERA178" && strings.Contains(candidate.Message, "UNICODEBYTE") {
				errors++
			}
		}
		if warnings != 1 || errors != 1 {
			t.Errorf("%s warnings=%d errors=%d checks=%+v candidates=%+v", engine, warnings, errors, result.RuntimeChecks, result.Candidates)
		}
	}
}

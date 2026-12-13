package analysis

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestBuiltinOptionalContractsUseExecutionGuards(t *testing.T) {
	result := analyzeOrdinaryCommandSource(t, strings.Join([]string{
		"@MAIN",
		"#DIM USER_N",
		"#DIM USER_TARGET, 2",
		`#DIMS USER_XML = "<root/>"`,
		`USER_N = DT_COLUMN_ADD("db", "label", , 0)`,
		`USER_N = VARSETEX("USER_TARGET", 1, , 0, 1)`,
		`USER_N = GSETFONT(0, "Arial")`,
		`USER_N = GSETFONT(0, "Arial", , 1)`,
		"RETURN",
		"",
	}, "\n"), model.Config{Engine: "emuera-em"})
	if len(result.Candidates) != 0 {
		t.Fatalf("optional checks escaped into parse candidates: %#v", result.Candidates)
	}
	want := map[string]bool{"DT_COLUMN_ADD": false, "VARSETEX": false, "GSETFONT": false}
	for _, check := range result.RuntimeChecks {
		if _, ok := want[check.PreconditionBuiltin]; !ok && check.PreconditionBuiltin != "" {
			continue
		}
		if check.Candidate.Code == "ERA178" {
			if check.PreconditionBuiltin == "" {
				if strings.Contains(check.Candidate.Message, "VARSETEX") {
					want["VARSETEX"] = true
					if check.Suppressed || check.OnConstruction {
						t.Fatalf("known VARSETEX target did not retain an execution diagnostic: %#v", check)
					}
				}
				continue
			}
			want[check.PreconditionBuiltin] = true
			if !check.Suppressed || check.OnConstruction {
				t.Fatalf("optional check is not execution-guarded: %#v", check)
			}
		}
	}
	for name, found := range want {
		if !found {
			t.Fatalf("missing optional check for %s: %#v", name, result.RuntimeChecks)
		}
	}
}

func TestBuiltinOptionalContractsKeepTrailingOmissionsValid(t *testing.T) {
	result := analyzeOrdinaryCommandSource(t, strings.Join([]string{
		"@MAIN",
		"#DIM USER_N",
		"#DIM USER_TARGET, 2",
		`USER_N = DT_COLUMN_ADD("db", "label")`,
		`USER_N = DT_COLUMN_ADD("db", "label", 1)`,
		`USER_N = VARSETEX("USER_TARGET", 1)`,
		`USER_N = VARSETEX("USER_TARGET", 1, 0)`,
		`USER_N = GSETFONT(0, "Arial", 12)`,
		"RETURN",
		"",
	}, "\n"), model.Config{Engine: "emuera-em"})
	for _, check := range result.RuntimeChecks {
		if check.Candidate.Code == "ERA178" {
			t.Fatalf("valid trailing omission produced diagnostic: %#v", result.RuntimeChecks)
		}
	}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA178" {
			t.Fatalf("valid trailing omission produced candidate: %#v", result.Candidates)
		}
	}
}

func TestBuiltinOptionalContractsRejectRetainedTrailingNilArguments(t *testing.T) {
	result := analyzeOrdinaryCommandSource(t, strings.Join([]string{
		"@MAIN",
		"#DIM USER_N",
		"#DIM USER_TARGET, 2",
		`#DIMS USER_XML = "<root/>"`,
		`USER_N = DT_COLUMN_ADD("db", "label",,)`,
		`USER_N = VARSETEX("USER_TARGET", 1,,,)`,
		`USER_N = GSETFONT(0, "Arial", 12,,)`,
		`USER_N = XML_GET("<root/>", "/root",,)`,
		`USER_N = XML_SET(USER_XML, "/root", "x",,)`,
		`USER_N = XML_ADDNODE(USER_XML, "/root", "<x/>",,)`,
		"RETURN",
		"",
	}, "\n"), model.Config{Engine: "emuera-em"})
	for line := 5; line <= 10; line++ {
		found := false
		for _, check := range result.RuntimeChecks {
			if check.Candidate.At.Line == line && strings.Contains(check.Candidate.Message, "cannot be omitted") {
				found = true
			}
		}
		for _, candidate := range result.Candidates {
			if candidate.At.Line == line && strings.Contains(candidate.Message, "cannot be omitted") {
				found = true
			}
		}
		if !found {
			t.Fatalf("retained nil on line %d was accepted: candidates=%#v checks=%#v", line, result.Candidates, result.RuntimeChecks)
		}
	}
}

func TestBuiltinOptionalContractsTrimSingleTrailingComma(t *testing.T) {
	result := analyzeOrdinaryCommandSource(t, strings.Join([]string{
		"@MAIN",
		"#DIM USER_N",
		"#DIM USER_TARGET, 2",
		`#DIMS USER_XML = "<root/>"`,
		`USER_N = DT_COLUMN_ADD("db", "label",)`,
		`USER_N = VARSETEX("USER_TARGET", 1,)`,
		`USER_N = GSETFONT(0, "Arial", 12,)`,
		`USER_N = XML_GET("<root/>", "/root",)`,
		`USER_N = XML_SET(USER_XML, "/root", "x",)`,
		`USER_N = XML_ADDNODE(USER_XML, "/root", "<x/>",)`,
		"RETURN",
		"",
	}, "\n"), model.Config{Engine: "emuera-em"})
	for _, check := range result.RuntimeChecks {
		if check.Candidate.Code == "ERA178" && !check.Suppressed {
			t.Fatalf("single trailing comma produced diagnostic: %#v", check)
		}
	}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA178" {
			t.Fatalf("single trailing comma produced candidate: %#v", candidate)
		}
	}
}

func TestGSetFontTwoArgumentsRemainAcceptedForEarlyReturnShape(t *testing.T) {
	result := analyzeOrdinaryCommandSource(t, "@MAIN\n#DIM USER_N\nUSER_N = GSETFONT(0, \"Arial\")\nRETURN\n", model.Config{Engine: "emuera-1824"})
	if !hasOrdinaryCommandCandidate(result, 3, "receives 2 arguments") {
		t.Fatalf("1824 minimum arity regression was not retained: %#v", result.Candidates)
	}
}

func TestGSetFontCommonProfileUsesExecutionGuard(t *testing.T) {
	result := analyzeOrdinaryCommandSource(t, "@MAIN\n#DIM USER_N\nGCREATE 0, 10, 10\nUSER_N = GSETFONT(0, \"Arial\")\nRETURN\n", model.Config{Engine: "common"})
	for _, check := range result.RuntimeChecks {
		if check.Candidate.Code == "ERA178" && check.PreconditionBuiltin == "GSETFONT" {
			if !check.Suppressed || check.OnConstruction {
				t.Fatalf("common GSETFONT check lost its execution guard: %#v", check)
			}
			return
		}
	}
	t.Fatalf("missing common GSETFONT execution check: %#v", result)
}

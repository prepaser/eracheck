package analyzer

import (
	"fmt"
	"strings"
	"testing"
)

func TestFirstWhileOrderedFailure(t *testing.T) {
	for _, test := range []struct {
		name      string
		initial   int
		condition string
		body      string
		firstCode string
		tail      bool
	}{
		{"zero after decrement", 1, "(--USER_N)+1/USER_N", "PRINTL body", "ERA146", false},
		{"domain after decrement", 0, "(--USER_N)+SQRT(USER_N)", "PRINTL body", "ERA178", false},
		{"domain on first entry", -1, "SQRT(USER_N)", "PRINTL body", "ERA178", false},
		{"domain safe on first entry", 0, "SQRT(USER_N)", "PRINTL body", "", true},
		{"zero safe", 2, "(--USER_N)+1/USER_N", "BREAK", "", true},
		{"domain safe", 1, "(--USER_N)+SQRT(USER_N)", "PRINTL body", "", true},
		{"short circuit", 1, "0 && ((--USER_N)+1/USER_N)", "PRINTL body", "", true},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(test.name+"/"+engine, func(t *testing.T) {
				source := fmt.Sprintf("@MAIN\n#DIM USER_N\n#DIM USER_Z\nSKIPDISP 0\nUSER_N=%d\nWHILE %s\n%s\nWEND\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n", test.initial, test.condition, test.body)
				result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{Engine: engine, World: "closed", AnalysisLevel: "full"})
				first, tail := 0, false
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Line == 6 && diagnostic.Code == test.firstCode && test.firstCode != "" {
						first++
					}
					tail = tail || diagnostic.Line == 10 && diagnostic.Code == "ERA146"
					if diagnostic.Line == 6 && test.firstCode == "" && (diagnostic.Code == "ERA146" || diagnostic.Code == "ERA178" || diagnostic.Code == "ERA156") {
						t.Fatalf("unexpected failure: %+v", result.Diagnostics)
					}
				}
				wantFirst := 0
				if test.firstCode != "" {
					wantFirst = 1
				}
				if first != wantFirst || tail != test.tail {
					t.Fatalf("first=%d tail=%t diagnostics: %+v", first, tail, result.Diagnostics)
				}
			})
		}
	}
}

func TestFirstWhileOrderedFailureRequiresUnambiguousEntry(t *testing.T) {
	for _, test := range []struct {
		name   string
		prefix string
		body   string
		method string
	}{
		{"outside entry", "GOTO USER_BODY\n", "$USER_BODY\nBREAK", ""},
		{"conditional prefix", "SIF 1\nUSER_N=2\n", "BREAK", ""},
		{"method override", "", "BREAK", "@SQRT(ARG)\n#FUNCTION\nRETURNF 1\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			condition := "(--USER_N)+1/USER_N"
			if test.method != "" {
				condition = "SQRT(--USER_N)"
			}
			source := "@MAIN\n#DIM USER_N\n#DIM USER_Z\nSKIPDISP 0\nUSER_N=1\n" + test.prefix + "WHILE " + condition + "\n" + test.body + "\nWEND\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n" + test.method
			result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			loopLine := 6 + strings.Count(test.prefix, "\n")
			tailLine := loopLine + strings.Count(test.body, "\n") + 4
			tail := false
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Line == loopLine && (diagnostic.Code == "ERA146" || diagnostic.Code == "ERA178" || diagnostic.Code == "ERA156") {
					t.Fatalf("unexpected failure: %+v", result.Diagnostics)
				}
				tail = tail || diagnostic.Line == tailLine && diagnostic.Code == "ERA146"
			}
			if !tail {
				t.Fatalf("missing reachable tail: %+v", result.Diagnostics)
			}
		})
	}
}

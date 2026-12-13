package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestXMLReplaceEvaluatesPayloadBeforeResourceLookup(t *testing.T) {
	for _, call := range []string{
		`USER_N = XML_REPLACE(999, "/root", TOSTR(1 / USER_ZERO))`,
		`USER_N = XML_REPLACE(999, TOSTR(1 / USER_ZERO))`,
		`USER_N = XML_REPLACE_BYNAME("missing", "/root", TOSTR(1 / USER_ZERO))`,
		`XML_REPLACE 999, "/root", TOSTR(1 / USER_ZERO)`,
		`XML_REPLACE 999, TOSTR(1 / USER_ZERO)`,
		`XML_REPLACE_BYNAME "missing", "/root", TOSTR(1 / USER_ZERO)`,
	} {
		t.Run(call, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\n" + call + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: "medium", Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			if !hasDiagnostic(result, "ERA146", 5) {
				t.Fatalf("mandatory payload division was skipped: %+v", result.Diagnostics)
			}
		})
	}
}

func TestXMLReplaceDoesNotEvaluatePastPayloadOrResourceFailure(t *testing.T) {
	for _, body := range []string{
		`XML_RELEASE 999
USER_N = XML_REPLACE(999, TOSTR(1 / USER_ZERO), "<root/>")`,
		`XML_RELEASE 999
XML_REPLACE 999, TOSTR(1 / USER_ZERO), "<root/>"`,
		`USER_N = XML_REPLACE(1 / USER_ZERO, "/root", "<")`,
	} {
		root := t.TempDir()
		source := "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\n" + body + "\nRETURN\n"
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: "full", Proofs: true})
		if err != nil {
			t.Fatal(err)
		}
		if hasAnyDiagnostic(result, "ERA146") {
			t.Fatalf("skipped argument division was evaluated: %+v", result.Diagnostics)
		}
	}
}

func TestXMLReplaceEvaluatesKeyAfterValidPayload(t *testing.T) {
	for _, test := range []struct {
		name, call string
		want       bool
	}{
		{"numeric command", `XML_REPLACE 1/USER_ZERO,"/r","<x/>"`, true},
		{"numeric expression", `USER_N=XML_REPLACE(1/USER_ZERO,"/r","<x/>")`, true},
		{"named command", `XML_REPLACE_BYNAME TOSTR(1/USER_ZERO),"/r","<x/>"`, true},
		{"named expression", `USER_N=XML_REPLACE_BYNAME(TOSTR(1/USER_ZERO),"/r","<x/>")`, true},
		{"two arguments", `XML_REPLACE 1/USER_ZERO,"<x/>"`, true},
		{"invalid payload", `XML_REPLACE 1/USER_ZERO,"/r","<"`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO=0\n" + test.call + "\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			if got := hasDiagnostic(result, "ERA146", 5); got != test.want {
				t.Fatalf("division = %t, want %t: %+v", got, test.want, result.Diagnostics)
			}
		})
	}
}

package integration

import (
	"fmt"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestConditionalOutputCallEffects(t *testing.T) {
	for _, tc := range []struct {
		name, expression string
		want             bool
	}{
		{"skipped and", `0 && REGEXPMATCH("x","x",USER_N,USER_A)`, true},
		{"skipped or", `1 || REGEXPMATCH("x","x",USER_N,USER_A)`, true},
		{"skipped regex without outputs", `0 && REGEXPMATCH("x","x")`, true},
		{"skipped enum", `0 && ENUMFUNCBEGINSWITH("MAIN")`, true},
		{"taken", `1 && REGEXPMATCH("x","x",USER_N,USER_A)`, false},
		{"taken or", `0 || REGEXPMATCH("x","x",USER_N,USER_A)`, false},
		{"unknown", `RAND(2) && REGEXPMATCH("x","x",USER_N,USER_A)`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			source := fmt.Sprintf("@MAIN\n#DIM USER_N\n#DIM USER_R\n#DIMS USER_A,2\nUSER_N=0\nUSER_R=%s\nPRINTV 1/USER_N\nRETURN\n", tc.expression)
			mustWriteFile(t, root+"/"+testMainFile, []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, d := range result.Diagnostics {
				found = found || d.Code == "ERA146" && d.Line == 7
			}
			if found != tc.want {
				t.Fatalf("ERA146 = %v, want %v: %+v", found, tc.want, result.Diagnostics)
			}
		})
	}
}

func TestDataTableOmittedOutputOperandsPreserveUnrelatedScalar(t *testing.T) {
	for _, row := range []string{"", "USER_R=DT_ROW_ADD(\"T\")\n"} {
		root := t.TempDir()
		source := "@MAIN\n#DIM USER_R\n#DIM USER_N\n#DIM USER_A,2\nUSER_R=DT_RELEASE(\"T\")\nUSER_R=DT_CREATE(\"T\")\n" + row + "USER_N=0\nUSER_R=DT_SELECT(\"T\",,,USER_A)\nPRINTV 1/USER_N\nRETURN\n"
		mustWriteFile(t, root+"/"+testMainFile, []byte(source), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: "full"})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, d := range result.Diagnostics {
			found = found || d.Code == "ERA146"
		}
		if !found {
			t.Fatalf("lost unrelated scalar, row %q: %+v", row, result.Diagnostics)
		}
	}
}

func TestDataTableOmittedOutputOperandsInvalidateDestination(t *testing.T) {
	for _, tc := range []struct {
		name, row string
		want      bool
	}{
		{"empty", "", true},
		{"row", "USER_R=DT_ROW_ADD(\"T\")\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_R\n#DIM USER_A,2\nUSER_R=DT_RELEASE(\"T\")\nUSER_R=DT_CREATE(\"T\")\n" + tc.row + "USER_A:0=1\nUSER_R=DT_SELECT(\"T\",,,USER_A)\nIF USER_A:0 == 1\nPRINTL ok\nENDIF\nRETURN\n"
			mustWriteFile(t, root+"/"+testMainFile, []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, d := range result.Diagnostics {
				found = found || d.Code == "ERA200"
			}
			if found != tc.want {
				t.Fatalf("ERA200 = %v, want %v: %+v", found, tc.want, result.Diagnostics)
			}
		})
	}
}

func TestSkippedOutputCallStillConstructsArguments(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, root+"/emuera.config", []byte("Reduce argument on load:YES\n"), 0o600)
	source := "@MAIN\n#DIM USER_R\nUSER_R=0 && REGEXPMATCH(TOSTR(1/0),\"x\")\nRETURN\n"
	mustWriteFile(t, root+"/"+testMainFile, []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range result.Diagnostics {
		if d.Code == "ERA146" && d.Line == 3 {
			return
		}
	}
	t.Fatalf("lost load-time argument failure: %+v", result.Diagnostics)
}

func TestMethodCommandOutputReferenceSelectorPhases(t *testing.T) {
	for _, command := range []struct {
		prefix string
		dim    string
	}{
		{`DT_COLUMN_NAMES "T",`, "#DIMS"},
		{`DT_TOXML "T",`, "#DIMS"},
		{`DT_SELECT "T",,,`, "#DIM"},
		{`ENUMFUNCBEGINSWITH "MAIN",`, "#DIMS"},
	} {
		for _, selector := range []struct {
			source   string
			division bool
		}{
			{"1/USER_Z", false},
			{"1/0", true},
		} {
			t.Run(command.prefix+selector.source, func(t *testing.T) {
				body := "@MAIN\n" + command.dim + " USER_A,3\n#DIM USER_Z\nUSER_Z=0\nDT_RELEASE \"T\"\nDT_CREATE \"T\"\n" + command.prefix + "USER_A:(" + selector.source + ")\nRETURN\n"
				result := analyzeSource(t, body, model.Config{Engine: testEngineEM, AnalysisLevel: "full"})
				if got := hasDiagnostic(result, "ERA146", 7); got != selector.division {
					t.Fatalf("selector division=%v, want %v: %+v", got, selector.division, result.Diagnostics)
				}
			})
		}
	}
}

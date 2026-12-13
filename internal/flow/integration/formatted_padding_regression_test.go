package integration

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestNumericFormattedPadding(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		skip, want bool
	}{
		{"negative", `{1,-1}`, false, true},
		{"narrowed negative", `{1,2147483648}`, false, true},
		{"narrowed zero", `{1,4294967296}`, false, false},
		{"string field", `%"x",-1%`, false, false},
		{"prior string field", `%"x",-1%{1,-1}`, false, true},
		{"tracked width", `{1,USER_WIDTH}`, false, true},
		{"tracked string width", `%"x",USER_WIDTH%`, false, false},
		{"skipped output", `{1,-1}`, true, false},
		{"earlier fault", `{1/0,-1}`, false, false},
		{"unselected branch", `\@0?{1,-1}#ok\@`, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("ReduceArgumentOnLoad:NO\nReduce arguments on load:NO\n"), 0o600)
			skip := "0"
			if tc.skip {
				skip = "1"
			}
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte("@MAIN\n#DIM USER_WIDTH\nUSER_WIDTH=-1\nSKIPDISP "+skip+"\nPRINTFORM "+tc.body+"\nRETURN\n"), 0o600)
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM, World: "closed"})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA156", 5); got != tc.want {
				t.Fatalf("ERA156 = %v, want %v: %+v", got, tc.want, result.Diagnostics)
			}
		})
	}
}

func TestFormattedBranchTrackedDivision(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       bool
	}{
		{"inactive", `\@0?{1,1/USER_Z}#ok\@`, false},
		{"active", `\@1?{1,1/USER_Z}#ok\@`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("ReduceArgumentOnLoad:NO\nReduce arguments on load:NO\n"), 0o600)
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte("@MAIN\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\nPRINTFORM "+tc.body+"\nRETURN\n"), 0o600)
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM, World: "closed"})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA146", 5); got != tc.want {
				t.Fatalf("ERA146 = %v, want %v: %+v", got, tc.want, result.Diagnostics)
			}
		})
	}
}

func TestFormattedBranchDivisionCommands(t *testing.T) {
	for _, command := range []string{"PRINTFORM", "PRINTSINGLEFORM", "PRINTPLAINFORM", "DRAWLINEFORM", "PUTFORM", "STRLENFORM"} {
		for _, tc := range []struct {
			name, predicate, prefix string
			want                    bool
		}{
			{"literal inactive", "0", "", false},
			{"literal active", "1", "", true},
			{"tracked inactive", "USER_Q", "", false},
			{"changed predicate", "USER_Q", "{++USER_Q}", true},
		} {
			t.Run(command+"/"+tc.name, func(t *testing.T) {
				dir := t.TempDir()
				mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("ReduceArgumentOnLoad:NO\nReduce arguments on load:NO\n"), 0o600)
				source := "@MAIN\n#DIM USER_Z\n#DIM USER_Q\nUSER_Z=0\nUSER_Q=0\nSKIPDISP 0\n" + command + " " + tc.prefix + `\@` + tc.predicate + `?{1,1/USER_Z}#ok\@` + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM, World: "closed"})
				if err != nil {
					t.Fatal(err)
				}
				if got := hasDiagnostic(result, "ERA146", 7); got != tc.want {
					t.Fatalf("ERA146 = %v, want %v: %+v", got, tc.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestNumericFormattedPaddingPaths(t *testing.T) {
	for _, tc := range []struct {
		name, statement string
		want            bool
	}{
		{"conditional selected", `PRINTFORM \@1?{1,USER_WIDTH}#ok\@`, true},
		{"conditional tracked", `PRINTFORM \@USER_COND?{1,USER_WIDTH}#ok\@`, true},
		{"conditional nested", `PRINTFORM \@1?\@1?{1,USER_WIDTH}#ok\@#other\@`, true},
		{"invalid inactive construction", `PRINTFORM \@1?{1,USER_WIDTH}#{"x"}\@`, false},
		{"earlier selected fault", `PRINTFORM \@1?{1/0,USER_WIDTH}#ok\@`, false},
		{"earlier mutation", `PRINTFORM {++USER_WIDTH}\@1?{1,USER_WIDTH}#ok\@`, false},
		{"conditional skipped", `PRINTFORM \@0?{1,USER_WIDTH}#ok\@`, false},
		{"formatted expression", `PRINTS @"{1,USER_WIDTH}"`, true},
		{"formatted expression alias", `PRINTSL @"{1,USER_WIDTH}"`, true},
		{"formatted call argument", `PRINTV STRLENS(@"{1,USER_WIDTH}")`, true},
		{"nested numeric expression", `PRINTV 1+STRLENS(@"{1,USER_WIDTH}")`, true},
		{"zero divisor before formatted numerator", `PRINTV STRLENS(@"{1,USER_WIDTH}")/0`, false},
		{"zero remainder before formatted numerator", `PRINTV STRLENS(@"{1,USER_WIDTH}")%0`, false},
		{"nonzero divisor after formatted numerator", `PRINTV STRLENS(@"{1,USER_WIDTH}")/1`, true},
		{"formatted divisor before numerator", `PRINTV 0/STRLENS(@"{1,USER_WIDTH}")`, true},
		{"nested string expression", `PRINTS TOSTR(STRLENS(@"{1,USER_WIDTH}"))`, true},
		{"invalid output type", `PRINTS STRLENS(@"{1,USER_WIDTH}")`, false},
		{"raw string assignment", `USER_S = {1,USER_WIDTH}`, true},
		{"string expression assignment", `USER_S '= @"{1,USER_WIDTH}"`, true},
		{"percent expression", `PRINTS @"%"x",USER_WIDTH%"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("ReduceArgumentOnLoad:NO\nReduce arguments on load:NO\n"), 0o600)
			source := "@MAIN\n#DIM USER_WIDTH\n#DIM USER_COND\n#DIMS USER_S\nUSER_WIDTH=-1\nUSER_COND=1\nSKIPDISP 0\n" + tc.statement + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM, World: "closed"})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA156", 8); got != tc.want {
				t.Fatalf("ERA156 = %v, want %v: %+v", got, tc.want, result.Diagnostics)
			}
		})
	}
}

func TestFormattedBranchDivisionWithCallInSelectedArm(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("ReduceArgumentOnLoad:NO\nReduce arguments on load:NO\n"), 0o600)
	source := "@MAIN\n#DIM USER_Z\n#DIM USER_Q\nUSER_Z=0\nUSER_Q=0\nSKIPDISP 0\nPRINTFORM " + `\@USER_Q?{1,1/USER_Z}#{USER_F()}\@` + "\nRETURN\n@USER_F()\n#FUNCTION\nRETURNF 1\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM, World: "closed"})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA146", 7) {
		t.Fatalf("inactive branch produced ERA146: %+v", result.Diagnostics)
	}
}

func TestNumericFormattedPaddingIncrementOrder(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		initial    int
		skip       bool
		want       bool
	}{
		{"value prefix", `{--USER_W,USER_W}`, 0, false, true},
		{"width prefix", `{1,--USER_W}`, 0, false, true},
		{"value postfix", `{USER_W--,USER_W}`, 0, false, true},
		{"width postfix negative", `{1,USER_W--}`, -1, false, true},
		{"width postfix zero", `{1,USER_W--}`, 0, false, false},
		{"value stays nonnegative", `{--USER_W,USER_W}`, 1, false, false},
		{"width stays nonnegative", `{1,--USER_W}`, 1, false, false},
		{"skipped", `{1,--USER_W}`, 0, true, false},
		{"earlier fault", `{1/USER_Z,--USER_W}`, 0, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("ReduceArgumentOnLoad:NO\nReduce arguments on load:NO\n"), 0o600)
			skip := 0
			if tc.skip {
				skip = 1
			}
			source := fmt.Sprintf("@MAIN\n#DIM USER_W\n#DIM USER_Z\nUSER_W=%d\nUSER_Z=0\nSKIPDISP %d\nPRINTFORM %s\nRETURN\n", tc.initial, skip, tc.body)
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM, World: "closed"})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Line == 7 && diagnostic.Code == "ERA156" && diagnostic.Message == "numeric formatted width narrows to a negative value"
			}
			if found != tc.want {
				t.Fatalf("padding error = %v, want %v: %+v", found, tc.want, result.Diagnostics)
			}
		})
	}
}

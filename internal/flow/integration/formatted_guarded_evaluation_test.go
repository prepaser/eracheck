package integration

import (
	"path/filepath"
	"strconv"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestFormattedGuardedEvaluation(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct {
			name, command, want string
			q, z                int
		}{
			{"nested active and", `PRINTS @"{1 && STRLENS(@"{1/USER_Z}")}"`, "ERA146", 0, 0},
			{"raw nested inactive and", `USER_S = {0 && STRLENS(@"{1/USER_Z}")}`, "", 0, 0},
			{"raw nested active and", `USER_S = {1 && STRLENS(@"{1/USER_Z}")}`, "ERA146", 0, 0},
			{"nested inactive ternary", `PRINTS @"{0 ? STRLENS(@"{1/USER_Z}") # 1}"`, "", 0, 0},
			{"nested active ternary", `PRINTS @"{1 ? STRLENS(@"{1/USER_Z}") # 1}"`, "ERA146", 0, 0},
			{"raw nested inactive or", `USER_S = {1 || STRLENS(@"{1/USER_Z}")}`, "", 0, 0},
			{"raw nested active or", `USER_S = {0 || STRLENS(@"{1/USER_Z}")}`, "ERA146", 0, 0},
			{"raw sibling failure", `USER_S = {0 && STRLENS(@"{1/USER_Z}")} {1/USER_Z}`, "ERA146", 0, 0},
			{"nested inactive and", `PRINTS @"{0 && STRLENS(@"{1/USER_Z}")}"`, "", 0, 0},
			{"unknown form condition", `PRINTFORM \@RAND:2?{1/USER_Z}#ok\@`, "", 0, 0},
			{"inactive ternary", `PRINTS 0?@"{1/USER_Z}"#"ok"`, "", 0, 0},
			{"active ternary", `PRINTS 1?@"{1/USER_Z}"#"ok"`, "ERA146", 0, 0},
			{"inactive assignment", `USER_S '= 0?@"{1/USER_Z}"#"ok"`, "", 0, 0},
			{"active assignment", `USER_S '= 1?@"{1/USER_Z}"#"ok"`, "ERA146", 0, 0},
			{"inactive short circuit", `IF 0 && STRLENS(@"{1/USER_Z}")`, "", 0, 0},
			{"active short circuit", `IF 1 && STRLENS(@"{1/USER_Z}")`, "ERA146", 0, 0},
			{"increment skips branch", `PRINTFORM {++USER_Q}\@USER_Q?{1/USER_Z}#ok\@`, "", -1, 0},
			{"increment selects branch", `PRINTFORM {++USER_Q}\@USER_Q?{1/USER_Z}#ok\@`, "ERA146", 0, 0},
			{"unrelated increment before width", `PRINTFORM {++USER_X}\@USER_Q?{1,USER_W}#ok\@`, "ERA156", 1, 0},
			{"printv first", `PRINTV STRLENS(@"{1/USER_Z}"),1`, "ERA146", 0, 0},
			{"printv last", `PRINTV 1,STRLENS(@"{1/USER_Z}")`, "ERA146", 0, 0},
			{"increment before division", `PRINTS @"{++USER_Z}{1/USER_Z}"`, "ERA146", 0, -1},
			{"increment makes divisor safe", `PRINTS @"{++USER_Z}{1/USER_Z}"`, "", 0, 0},
			{"numeric method", `PRINTV ISNUMERIC(@"{1/USER_Z}")`, "ERA146", 0, 0},
			{"concatenation", `PRINTS "x"+@"{1/USER_Z}"`, "ERA146", 0, 0},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				dir := t.TempDir()
				mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("ReduceArgumentOnLoad:NO\nReduce arguments on load:NO\n"), 0o600)
				source := "@MAIN\n#DIM USER_Q\n#DIM USER_Z\n#DIM USER_X\n#DIM USER_W\n#DIMS USER_S\nUSER_Q=" + strconv.Itoa(tc.q) + "\nUSER_Z=" + strconv.Itoa(tc.z) + "\nUSER_X=0\nUSER_W=-1\nSKIPDISP 0\n" + tc.command + "\n"
				if tc.name == "inactive short circuit" || tc.name == "active short circuit" {
					source += "ENDIF\n"
				}
				source += "RETURN\n"
				mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				found := hasDiagnostic(result, "ERA146", 12) || hasDiagnostic(result, "ERA156", 12)
				if tc.want == "" && found || tc.want != "" && !hasDiagnostic(result, tc.want, 12) {
					t.Fatalf("want %q at line 12: %+v", tc.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestFormattedConditionAfterCall(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct {
			name, body string
			want       bool
		}{
			{"clear condition", "USER_G=0\nRETURNF 1\n", false},
			{"set condition", "USER_G=1\nRETURNF 1\n", true},
			{"conditional write", "IF RAND:2\nUSER_G=0\nENDIF\nRETURNF 1\n", false},
			{"failure before write", "PRINTV 1/0\nUSER_G=1\nRETURNF 1\n", false},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				dir := t.TempDir()
				mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("ReduceArgumentOnLoad:NO\nReduce arguments on load:NO\n"), 0o600)
				mustWriteFile(t, filepath.Join(dir, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
				source := "@MAIN\n#DIM USER_Z\nUSER_G=0\nUSER_Z=0\nSKIPDISP 0\nPRINTFORM {USER_F()}\\@USER_G?{1/USER_Z}#ok\\@\nRETURN\n@USER_F()\n#FUNCTION\n" + tc.body
				mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil || hasDiagnostic(result, "ERA146", 6) != tc.want {
					t.Fatalf("want reached division %v: %v, %+v", tc.want, err, result.Diagnostics)
				}
			})
		}
	}
}

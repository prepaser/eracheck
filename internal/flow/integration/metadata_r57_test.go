package integration

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestMetadataConstructionOperators(t *testing.T) {
	for _, test := range []struct {
		name, expression string
		increments       int
	}{
		{"multiply", `GETNUM(USER_A,"key",++USER_X)*2`, 1},
		{"subtract", `GETNUM(USER_A,"key",++USER_X)-1`, 1},
		{"compare", `GETNUM(USER_A,"key",++USER_X)==0`, 1},
		{"abs", `ABS(GETNUM(USER_A,"key",++USER_X))`, 1},
		{"ternary", `1?GETNUM(USER_A,"key",++USER_X)#0`, 1},
		{"two sites", `GETNUM(USER_A,"key",++USER_X)+GETNUM(USER_A,"key",++USER_X)`, 2},
		{"mode division", `GETNUM(USER_A,"key",++USER_X/2)`, 1},
	} {
		for _, load := range []string{"YES", "NO"} {
			for _, skip := range []int{0, 1} {
				t.Run(fmt.Sprintf("%s/%s/%d", test.name, load, skip), func(t *testing.T) {
					root := t.TempDir()
					mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:"+load+"\n"), 0o600)
					source := fmt.Sprintf("@MAIN\n#DIM USER_A,3\n#DIM USER_X\n#DIM USER_Z\nUSER_X=1\nUSER_Z=0\nSKIPDISP %d\nPRINTV %s\nSKIPDISP 0\nIF USER_X==1\nPRINTV 1/USER_Z\nENDIF\nIF USER_X==%d\nPRINTV 1/USER_Z\nENDIF\nRETURN\n", skip, test.expression, 1+test.increments)
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
					if err != nil || !hasDiagnostic(result, "ERA146", 11) || hasDiagnostic(result, "ERA146", 14) != (load == "NO") {
						t.Fatalf("construction paths: %v, %+v", err, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestMetadataConstructionFoldedKeys(t *testing.T) {
	for _, statement := range []string{
		`PRINTV GETNUM(USER_A,"k"+"ey",++USER_X)`,
		`PRINTV GETNUM(USER_A,TOSTR(1),++USER_X)`,
		`PRINTS ERDNAME(USER_A,1-1,++USER_X)`,
		`PRINTS ERDNAME(USER_A,USER_C,++USER_X)`,
	} {
		for _, load := range []string{"YES", "NO"} {
			t.Run(statement+"/"+load, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:"+load+"\n"), 0o600)
				source := "@MAIN\n#DIM USER_A,3\n#DIM CONST USER_C=0\n#DIM USER_X\n#DIM USER_Z\nUSER_X=1\nUSER_Z=0\nSKIPDISP 0\n" + statement + "\nIF USER_X==1\nPRINTV 1/USER_Z\nENDIF\nIF USER_X==2\nPRINTV 1/USER_Z\nENDIF\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
				if err != nil || !hasDiagnostic(result, "ERA146", 11) || hasDiagnostic(result, "ERA146", 14) != (load == "NO") {
					t.Fatalf("folded key construction paths: %v, %+v", err, result.Diagnostics)
				}
			})
		}
	}
}

func TestReplaceConstructionCachedOutputs(t *testing.T) {
	for _, test := range []struct {
		name, load, statement string
		skip                  int
		want                  []int
	}{
		{"load skipped", "YES", `PRINTS REPLACE("a","a","b",++USER_X)`, 1, []int{11}},
		{"load active", "YES", `PRINTS REPLACE("a","a","b",++USER_X)`, 0, []int{14}},
		{"runtime two sites", "NO", `PRINTS REPLACE("a","a","b",++USER_X)+REPLACE("a","a","b",++USER_X)`, 0, []int{17, 20}},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:"+test.load+"\n"), 0o600)
			source := fmt.Sprintf("@MAIN\n#DIM USER_X\n#DIM USER_Z\nUSER_X=1\nUSER_Z=0\nSKIPDISP %d\n%s\nSKIPDISP 0\nIF USER_X==1\n; control\nPRINTV 1/USER_Z\nENDIF\nIF USER_X==2\nPRINTV 1/USER_Z\nENDIF\nIF USER_X==3\nPRINTV 1/USER_Z\nENDIF\nIF USER_X==5\nPRINTV 1/USER_Z\nENDIF\nRETURN\n", test.skip, test.statement)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range []int{11, 14, 17, 20} {
				want := false
				for _, expected := range test.want {
					want = want || line == expected
				}
				if hasDiagnostic(result, "ERA146", line) != want {
					t.Fatalf("line %d: %+v", line, result.Diagnostics)
				}
			}
		})
	}
}

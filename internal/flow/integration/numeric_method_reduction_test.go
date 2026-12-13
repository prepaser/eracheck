package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestNumericMethodReductionRequiresAllChildren(t *testing.T) {
	cases := []struct {
		name, expression string
		want             bool
	}{
		{"sqrt skipped or", "1 || SQRT(1 ? -1 # USER_X)", false},
		{"sqrt skipped and", "0 && SQRT(1 ? -1 # USER_X)", false},
		{"sqrt taken or", "0 || SQRT(1 ? -1 # USER_X)", true},
		{"sqrt taken and", "1 && SQRT(1 ? -1 # USER_X)", true},
		{"sqrt possibly taken", "RAND(2) || SQRT(1 ? -1 # USER_X)", true},
		{"sqrt folded", "1 || SQRT(1 ? -1 # 1)", true},
		{"sqrt safe", "1 || SQRT(1 ? 1 # USER_X)", false},
		{"cbrt skipped", "1 || CBRT(1 ? -1 # USER_X)", false},
		{"cbrt taken", "0 || CBRT(1 ? -1 # USER_X)", true},
		{"cbrt folded", "1 || CBRT(1 ? -1 # 1)", true},
		{"power skipped", "1 || POWER(2, 1 ? 63 # USER_X)", false},
		{"power taken", "0 || POWER(2, 1 ? 63 # USER_X)", true},
		{"power folded", "1 || POWER(2, 1 ? 63 # 1)", true},
	}
	for _, engine := range []string{"emuera-em", "emuera-1824"} {
		for _, reduction := range []string{"NO", "YES"} {
			for _, tc := range cases {
				t.Run(engine+"/"+reduction+"/"+tc.name, func(t *testing.T) {
					root := t.TempDir()
					erb := filepath.Join(root, "ERB")
					mustMkdirAll(t, erb, 0o755)
					mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:"+reduction+"\n"), 0o600)
					mustWriteFile(t, filepath.Join(erb, testMainFile), []byte("@SYSTEM_TITLE\n#DIM USER_X\nUSER_X=1\nPRINTV "+tc.expression+"\nRETURN\n"), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine})
					if err != nil {
						t.Fatal(err)
					}
					found := false
					for _, diagnostic := range result.Diagnostics {
						found = found || diagnostic.Code == "ERA178"
					}
					if found != tc.want {
						t.Fatalf("ERA178 = %t, want %t: %+v", found, tc.want, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestNumericMethodReductionUsesOwnerScope(t *testing.T) {
	cases := []struct {
		name, global, source string
		want                 bool
	}{
		{"other function constant", "", "@SYSTEM_TITLE\n#DIM USER_X\nUSER_X=1\nPRINTV 1 || SQRT(1 ? -1 # USER_X)\nRETURN\n@OTHER\n#DIM CONST USER_X=1\nRETURN\n", false},
		{"local shadows global", "#DIM CONST USER_X=1\n", "@SYSTEM_TITLE\n#DIM USER_X\nUSER_X=1\nPRINTV 1 || SQRT(1 ? -1 # USER_X)\nRETURN\n", false},
		{"parameter shadows global", "#DIM CONST USER_X=1\n", "@SYSTEM_TITLE(USER_X)\nPRINTV 1 || SQRT(1 ? -1 # USER_X)\nRETURN\n", false},
		{"local constant", "", "@SYSTEM_TITLE\n#DIM CONST USER_X=1\nPRINTV 1 || SQRT(1 ? -1 # USER_X)\nRETURN\n", true},
		{"constant array", "#DIM CONST USER_A,2=1,2\n", "@SYSTEM_TITLE\nPRINTV 1 || SQRT(1 ? -1 # USER_A:0)\nRETURN\n", true},
		{"constant array dynamic index", "#DIM CONST USER_A,2=1,2\n", "@SYSTEM_TITLE\n#DIM USER_X\nPRINTV 1 || SQRT(1 ? -1 # USER_A:USER_X)\nRETURN\n", false},
	}
	for _, engine := range []string{"emuera-em", "emuera-1824"} {
		for _, reduction := range []string{"NO", "YES"} {
			for _, tc := range cases {
				t.Run(engine+"/"+reduction+"/"+tc.name, func(t *testing.T) {
					root := t.TempDir()
					mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:"+reduction+"\n"), 0o600)
					mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte(tc.global), 0o600)
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(tc.source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine})
					if err != nil {
						t.Fatal(err)
					}
					found := false
					for _, diagnostic := range result.Diagnostics {
						found = found || diagnostic.Code == "ERA178"
					}
					if found != tc.want {
						t.Fatalf("ERA178 = %t, want %t: %+v", found, tc.want, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestNumericBitwiseOrGuard(t *testing.T) {
	cases := []struct {
		name, expression string
		power, sqrt      bool
	}{
		{"known bit on left", "(1 | CBRT(2)) || POWER(255 !| USER_X,-3)", false, false},
		{"comparison bit", "((USER_Y != -5690016402308753780) | CBRT(2147483647)) || POWER(255 !| USER_X,-3)", false, false},
		{"known bit on right", "(CBRT(2) | 1) || POWER(255 !| USER_X,-3)", false, false},
		{"zero bit taken", "(0 | CBRT(0)) || POWER(255 !| USER_X,-3)", true, false},
		{"evaluated invalid sibling", "(1 | SQRT(1 ? -1 # USER_X)) || POWER(255 !| USER_X,-3)", false, true},
		{"mutation", "((USER_X == 0) | (++USER_X)) || POWER(255 !| USER_X,-3)", true, false},
	}
	for _, engine := range []string{"emuera-em", "emuera-1824"} {
		for _, reduction := range []string{"NO", "YES"} {
			for _, tc := range cases {
				t.Run(engine+"/"+reduction+"/"+tc.name, func(t *testing.T) {
					root := t.TempDir()
					mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:"+reduction+"\n"), 0o600)
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@SYSTEM_TITLE\n#DIM USER_X\n#DIM USER_Y\nUSER_X=-1\nUSER_Y=3\nPRINTV "+tc.expression+"\nRETURN\n"), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine})
					if err != nil {
						t.Fatal(err)
					}
					power, sqrt := false, false
					for _, diagnostic := range result.Diagnostics {
						if diagnostic.Code == "ERA178" {
							power = power || strings.Contains(diagnostic.Message, "POWER")
							sqrt = sqrt || strings.Contains(diagnostic.Message, "SQRT")
						}
					}
					if power != tc.power || sqrt != tc.sqrt {
						t.Fatalf("POWER=%t SQRT=%t, want %t %t: %+v", power, sqrt, tc.power, tc.sqrt, result.Diagnostics)
					}
				})
			}
		}
	}
}

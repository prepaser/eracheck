package analysis

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

func TestLoaderConstructionFrontierPrecedesReduction(t *testing.T) {
	for _, tc := range []struct {
		name, globals, private, first, second, divisor string
		wantHeader, wantConstError, wantMethodError    bool
	}{
		{"private missing name", "#DIM USER_X=0\n", "#DIM CONST USER_C=1\n", `GETNUM(ITEMPRICE,"",++USER_X)`, "USER_C", "USER_X-1", false, false, false},
		{"literal control", "#DIM USER_X=0\n", "", `GETNUM(ITEMPRICE,"",++USER_X)`, "1", "USER_X-1", true, false, false},
		{"global name control", "#DIM USER_X=0\n#DIM CONST USER_C=1\n", "", `GETNUM(ITEMPRICE,"",++USER_X)`, "USER_C", "USER_X-1", true, false, false},
		{"private missing real fault", "#DIM USER_X=0\n", "#DIM CONST USER_C=1\n", `GETNUM(ITEMPRICE,"",++USER_X)`, "USER_C", "USER_X", true, false, false},
		{"missing method", "#DIM USER_X=0\n", "", `GETNUM(ITEMPRICE,"",++USER_X)`, "USER_BAD(1)", "USER_X-1", false, false, true},
		{"constant target", "#DIM USER_X=0\n#DIM CONST USER_C,1=0\n", "", `GETNUM(ITEMPRICE,"",(++USER_X)+(++USER_C:0))`, "1", "USER_X-1", false, true, false},
		{"mutable target", "#DIM USER_X=0\n#DIM USER_M,1=0\n", "", `GETNUM(ITEMPRICE,"",(++USER_X)+(++USER_M:0))`, "1", "USER_X-1", true, false, false},
		{"excess rank", "#DIM USER_X=0\n#DIM USER_C,3\n", "", `GETNUM(ITEMPRICE,"",++USER_X)+USER_C:0:0`, "1", "USER_X-1", false, false, false},
		{"proper rank", "#DIM USER_X=0\n#DIM USER_C,3\n", "", `GETNUM(ITEMPRICE,"",++USER_X)+USER_C:0`, "1", "USER_X-1", true, false, false},
		{"missing rank", "#DIM USER_X=0\n#DIM USER_D,2,2\n", "", `GETNUM(ITEMPRICE,"",++USER_X)+USER_D:0`, "1", "USER_X-1", false, false, false},
		{"rank two", "#DIM USER_X=0\n#DIM USER_D,2,2\n", "", `GETNUM(ITEMPRICE,"",++USER_X)+USER_D:0:0`, "1", "USER_X-1", true, false, false},
		{"whole rank two", "#DIM USER_X=0\n#DIM USER_D,2,2\n", "", `GETNUM(ITEMPRICE,"",++USER_X)+USER_D`, "1", "USER_X-1", true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := "@USER_A\n" + tc.private + "#DIM USER_P,2=" + tc.first + "," + tc.second + "\nRETURN\n@USER_B(ARG=GETNUM(ITEMPRICE,\"\",1/(" + tc.divisor + ")))\nRETURN\n@MAIN\nRETURN\n"
			result := analyzeInitialValueFiles(t, map[string]string{"global.erh": tc.globals, "main.erb": source})
			declarationLine := 2 + strings.Count(tc.private, "\n")
			headerLine := declarationLine + 2
			if got := hasInitialValueCandidate(result, "ERA176", headerLine); got != tc.wantHeader {
				t.Errorf("header fault=%v, want %v: %#v", got, tc.wantHeader, result.Candidates)
			}
			if got := hasInitialValueCandidate(result, "ERA170", declarationLine); tc.wantConstError && !got {
				t.Errorf("missing constant-target diagnostic: %#v", result.Candidates)
			}
			if (tc.name == "excess rank" || tc.name == "missing rank") && !hasInitialValueCandidate(result, "ERA170", declarationLine) {
				t.Errorf("missing invalid-selector diagnostic: %#v", result.Candidates)
			}
			if got := hasInitialValueCandidate(result, "ERA177", declarationLine); tc.wantMethodError && !got {
				t.Errorf("missing method diagnostic: %#v", result.Candidates)
			}
		})
	}
}

func TestGlobalInitializerConstructionPrecedesReduction(t *testing.T) {
	for _, tc := range []struct {
		name, target string
		wantHeader   bool
	}{
		{"constant", "++USER_C:0", false},
		{"mutable", "++USER_M", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			globals := "#DIM USER_X=0\n#DIM CONST USER_C,1=0\n#DIM USER_M,1=0\n#DIM USER_P,2=GETNUM(ITEMPRICE,\"\",++USER_X)," + tc.target + "\n"
			source := "@USER_B(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_X-1)))\nRETURN\n@MAIN\nRETURN\n"
			result := analyzeInitialValueFiles(t, map[string]string{"global.erh": globals, "main.erb": source})
			if got := hasInitialValueCandidate(result, "ERA176", 1); got != tc.wantHeader {
				t.Fatalf("header fault=%v, want %v: %#v", got, tc.wantHeader, result.Candidates)
			}
			if tc.name == "constant" && !hasInitialValueCandidate(result, "ERA170", 4) {
				t.Fatalf("missing constant-target diagnostic: %#v", result.Candidates)
			}
		})
	}
}

func TestPrivateInitializerCannotCallLaterUserMethod(t *testing.T) {
	source := "@USER_A\n#DIM USER_P,2=GETNUM(ITEMPRICE,\"\",++USER_X),USER_F(1)\nRETURN\n@USER_B(ARG=GETNUM(ITEMPRICE,\"\",1/USER_X))\nRETURN\n@MAIN\nRETURN\n@USER_F(ARG)\n#FUNCTION\nRETURNF ARG\n"
	result := analyzeInitialValueFiles(t, map[string]string{"global.erh": "#DIM USER_X=0\n", "main.erb": source})
	if !hasInitialValueCandidate(result, "ERA176", 4) || !hasInitialValueCandidate(result, "ERA177", 2) {
		t.Fatalf("missing construction error or later zero division: %#v", result.Candidates)
	}
}

func TestUncertainInitializerConstructionWidensPossibleEffects(t *testing.T) {
	for _, tc := range []struct {
		name, globals, source string
		header                int
	}{
		{"private", "#DIM USER_X=0\n", "@USER_A\n#DIM USER_P,2=GETNUM(ITEMPRICE,\"\",++USER_X),USER_EXTENSION(1)\nRETURN\n@USER_B(ARG=GETNUM(ITEMPRICE,\"\",1/USER_X))\nRETURN\n@MAIN\nRETURN\n", 4},
		{"global", "#DIM USER_X=0\n#DIM USER_P,2=GETNUM(ITEMPRICE,\"\",++USER_X),USER_EXTENSION(1)\n", "@USER_B(ARG=GETNUM(ITEMPRICE,\"\",1/USER_X))\nRETURN\n@MAIN\nRETURN\n", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for name, source := range map[string]string{"global.erh": tc.globals, "main.erb": tc.source} {
				if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em", TypedOperands: contracts.TypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies()})
			if err != nil {
				t.Fatal(err)
			}
			result := Analyze(loaded.Project, model.Config{Engine: "emuera-em", World: "open"})
			if hasInitialValueCandidate(result, "ERA176", tc.header) || hasInitialValueCandidate(result, "ERA177", 2) {
				t.Fatalf("uncertain construction produced a definite diagnostic: %#v", result.Candidates)
			}
		})
	}
}

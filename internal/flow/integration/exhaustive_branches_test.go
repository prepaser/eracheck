package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestExhaustiveBranchesImplicitReturn(t *testing.T) {
	sel := "@F(USER_X)\n#FUNCTION\n#DIM USER_X\nSELECTCASE USER_X\nCASE 0\nRETURNF 0\nCASE IS > 0\nRETURNF 1\nCASE IS < 0\nRETURNF 2\nENDSELECT\n"
	rnd := "@F\n#FUNCTION\nSELECTCASE RAND:3\nCASE 0\nRETURNF 0\nCASE 1\nRETURNF 1\nCASE 2\nRETURNF 2\nENDSELECT\n"
	branch := "@F(USER_X)\n#FUNCTION\n#DIM USER_X\nIF USER_X==0\nRETURNF 0\nELSEIF USER_X>0\nRETURNF 1\nELSEIF USER_X<0\nRETURNF 2\nENDIF\n"
	tests := []struct {
		name, source string
		want         bool
	}{
		{"select", sel, false},
		{"empty case", strings.Replace(sel, "CASE 0\nRETURNF 0", "CASE 0", 1), true},
		{"empty middle case", strings.Replace(sel, "CASE IS > 0\nRETURNF 1", "CASE IS > 0", 1), true},
		{"select gap", strings.Replace(sel, "CASE IS < 0", "CASE IS < -1", 1), true},
		{"select branch falls through", strings.Replace(sel, "RETURNF 2", "PRINTV 2", 1), true},
		{"later implicit return", sel + "RETURN\n", false},
		{"unrelated exit", "@F(USER_X)\n#FUNCTION\n#DIM USER_X\nIF USER_X\nRETURN\nENDIF\n" + strings.TrimPrefix(sel, "@F(USER_X)\n#FUNCTION\n#DIM USER_X\n"), true},
		{"nested", "@F(USER_X)\n#FUNCTION\n#DIM USER_X\nIF USER_X\n" + strings.TrimPrefix(sel, "@F(USER_X)\n#FUNCTION\n#DIM USER_X\n") + "ELSE\nRETURNF 0\nENDIF\n", false},
		{"symbolic thresholds", "@F(USER_X,USER_Y)\n#FUNCTION\n#DIM USER_X\n#DIM USER_Y\nSELECTCASE USER_X\nCASE IS > USER_Y/2\nRETURNF 1\nCASE IS <= USER_Y/2\nRETURNF 0\nENDSELECT\n", false},
		{"changing threshold", "@F(USER_X)\n#FUNCTION\n#DIM USER_X\nSELECTCASE USER_X\nCASE IS > RAND:10\nRETURNF 1\nCASE IS <= RAND:10\nRETURNF 0\nENDSELECT\n", true},
		{"skipped assignment", "@F\n#FUNCTION\nSIF FLAG:0\nTFLAG:3=RAND:3\nSELECTCASE TFLAG:3\nCASE 0\nRETURNF 0\nCASE 1\nRETURNF 1\nCASE 2\nRETURNF 2\nENDSELECT\n", true},
		{"dynamic array selector", "@F\n#FUNCTION\nTFLAG:RAND:2=RAND:3\nSELECTCASE TFLAG:RAND:2\nCASE 0\nRETURNF 0\nCASE 1\nRETURNF 1\nCASE 2\nRETURNF 2\nENDSELECT\n", true},
		{"random writes", "@F\n#FUNCTION\nTFLAG:3=RAND:3\nSELECTCASE TFLAG:3\nCASE 0\nTFLAG:4=2\nRETURNF 0\nCASE 1\nTFLAG:4=2\nRETURNF 1\nCASE 2\nTFLAG:4=2\nRETURNF 2\nENDSELECT\n", false},
		{"random direct", rnd, false},
		{"random gap", strings.Replace(rnd, "CASE 2", "CASE 3", 1), true},
		{"if", branch, false},
		{"if gap", strings.Replace(branch, "USER_X<0", "USER_X<-1", 1), true},
		{"if changed", strings.Replace(branch, "USER_X<0", "OTHER<0", 1), true},
	}
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tt := range tests {
			t.Run(engine+"/"+tt.name, func(t *testing.T) {
				r := analyzeSource(t, tt.source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if got := hasDiagnostic(r, "ERA163", 1); got != tt.want {
					t.Fatalf("ERA163=%t want %t diagnostics=%+v", got, tt.want, r.Diagnostics)
				}
			})
		}
	}
}

func TestExhaustiveSelectionOfMethodConstants(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tt := range []struct {
			name, extra, replace string
			want                 bool
		}{
			{"complete", "", "", false},
			{"missing case", "", "CASE USER_C", true},
			{"implicit callee return", "", "CASE IS < 0", true},
			{"local shadow", "#DIM USER_C\n", "", true},
		} {
			t.Run(engine+"/"+tt.name, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "constants.erh"), []byte("#DIM CONST USER_A=0\n#DIM CONST USER_B=1\n#DIM CONST USER_C=2\n"), 0600)
				src := "@USER_F(USER_N)\n#FUNCTION\n#DIM USER_N\n" + tt.extra + "SELECTCASE USER_G(USER_N)\nCASE USER_A\nRETURNF 0\nCASE USER_B\nRETURNF 1\nCASE USER_C\nRETURNF 2\nENDSELECT\n@USER_G(USER_N)\n#FUNCTION\n#DIM USER_N\nSELECTCASE USER_N\nCASE 0\nRETURNF USER_A\nCASE IS > 0\nRETURNF USER_B\nCASE IS < 0\nRETURNF USER_C\nENDSELECT\n"
				if tt.replace != "" {
					replacement := tt.replace + "+1"
					if tt.name == "implicit callee return" {
						replacement = "CASE IS < -1"
					}
					src = strings.Replace(src, tt.replace, replacement, 1)
				}
				mustWriteFile(t, filepath.Join(root, "main.erb"), []byte(src), 0600)
				r, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				if got := hasDiagnostic(r, "ERA163", 1); got != tt.want {
					t.Fatalf("ERA163=%t want %t: %+v", got, tt.want, r.Diagnostics)
				}
			})
		}
	}
}

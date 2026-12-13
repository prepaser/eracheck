package analyzer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCertifiedCallPrecisionRequiresSummaries(t *testing.T) {
	for _, test := range []struct{ name, source, condition string }{
		{"branch default", "@MAIN\nIF F()!=7\nPRINTL body\nENDIF\n@F(ARG=0)\n#FUNCTION\nIF ARG==0\nRETURNF 7\nELSE\nRETURNF 8\nENDIF\n", "IF F()!=7"},
		{"branch ref arithmetic", "@MAIN\n#DIM TABLE,2\nTABLE:0=6\nIF F(TABLE,0)!=7\nPRINTL body\nENDIF\n@F(USER_A,ARG)\n#FUNCTION\n#DIM REF USER_A,0\nIF ARG==0\nRETURNF USER_A:0+1\nELSE\nRETURNF 8\nENDIF\n", "IF F(TABLE,0)!=7"},
		{"ref preservation", "@MAIN\n#DIM TABLE,2\n#DIM VALUE\nTABLE:0=7\nVALUE=F(TABLE,0)\nIF TABLE:0 != 7\nPRINTL body\nENDIF\n@F(USER_A,ARG)\n#FUNCTION\n#DIM REF USER_A,0\nRETURNF USER_A:ARG\n", "IF TABLE:0 != 7"},
		{"branch ref preservation", "@MAIN\n#DIM TABLE,2\n#DIM VALUE\nTABLE:0=7\nVALUE=F(TABLE,0)\nIF TABLE:0 != 7\nPRINTL body\nENDIF\n@F(USER_A,ARG)\n#FUNCTION\n#DIM REF USER_A,0\nIF ARG==0\nRETURNF USER_A:0\nELSE\nRETURNF USER_A:1\nENDIF\n", "IF TABLE:0 != 7"},
		{"ref branch", "@MAIN\n#DIM TABLE,2\nTABLE:0=7\nIF F(TABLE,0) != 7\nPRINTL body\nENDIF\n@F(USER_A,ARG)\n#FUNCTION\n#DIM REF USER_A,0\nIF ARG == 0\nRETURNF USER_A:0\nELSE\nRETURNF USER_A:1\nENDIF\n", "IF F(TABLE,0) != 7"},
		{"formal slot", "@MAIN\nIF F(0) != 1\nPRINTL body\nENDIF\n@F(ARG)\n#FUNCTION\nIF ARG:0 == 0\nRETURNF ARG:0+1\nELSE\nRETURNF ARG:0+2\nENDIF\n", "IF F(0) != 1"},
		{"ref index argument", "@MAIN\n#DIM TABLE,3\nTABLE:2=7\nIF F(TABLE,2) != 7\nPRINTL body\nENDIF\n@F(USER_A,ARG)\n#FUNCTION\n#DIM REF USER_A,0\nRETURNF USER_A:ARG\n", "IF F(TABLE,2) != 7"},
		{"trycall post", "@RESET\nDELALLCHARA\nADDVOIDCHARA\nRETURN\n@MAIN\nTRYCALL RESET\nIF CHARANUM != 1\nPRINTL observed\nENDIF\n", "IF CHARANUM != 1"},
		{"branch return", "@MAIN\nIF PICK_VALUE(0) == 1\nPRINTL observed\nENDIF\n@PICK_VALUE(ARG)\n#FUNCTION\nIF ARG == 0\nRETURNF ARG + 1\nELSE\nRETURNF ARG + 2\nENDIF\n", "IF PICK_VALUE(0) == 1"},
		{"rank two ref", "@MAIN\n#DIM GRID,2,3\nGRID:0:1 = 7\nIF READ_GRID(GRID) == 7\nPRINTL observed\nENDIF\n@READ_GRID(USER_A)\n#FUNCTION\n#DIM REF USER_A,0,0\nRETURNF USER_A:0:1\n", "IF READ_GRID(GRID) == 7"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, facadeTestFile), []byte(test.source), 0o600); err != nil {
				t.Fatal(err)
			}
			line := strings.Count(test.source[:strings.Index(test.source, test.condition)], "\n") + 1
			for _, level := range []string{"minimal", "light", "medium", "heavy", "full"} {
				t.Run(level, func(t *testing.T) {
					result, err := AnalyzeWithOptions(root, Options{AnalysisLevel: level, Proofs: true})
					if err != nil {
						t.Fatal(err)
					}
					found := false
					for _, diagnostic := range result.Diagnostics {
						if diagnostic.Code == "ERA200" && diagnostic.Line == line {
							found = true
							if diagnostic.Proof == nil {
								t.Fatal("certified condition has no proof")
							}
						}
					}
					if want := level == "heavy" || level == "full"; found != want {
						t.Fatalf("condition certified=%v, want %v: %#v", found, want, result.Diagnostics)
					}
				})
			}
		})
	}
}

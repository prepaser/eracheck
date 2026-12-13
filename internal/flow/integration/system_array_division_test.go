package integration

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestSystemArrayDivisionRequiresCertifiedBoundAndOrigin(t *testing.T) {
	cases := []struct {
		name, header, body, csv string
		want                    bool
	}{
		{"local", "", "LOCAL:20=0\nPRINTV 1/LOCAL:20", "", true},
		{"flag", "", "FLAG:99=0\nPRINTV 1/(FLAG:99-0)", "", true},
		{"tflag", "", "TFLAG:42=0\nPRINTV 1/TFLAG:42", "", true},
		{"local default last", "", "LOCAL:999=0\nPRINTV 1/LOCAL:999", "", true},
		{"local default after", "", "LOCAL:1000=0\nPRINTV 1/LOCAL:1000", "", false},
		{"flag default last", "", "FLAG:9999=0\nPRINTV 1/FLAG:9999", "", true},
		{"flag default after", "", "FLAG:10000=0\nPRINTV 1/FLAG:10000", "", false},
		{"tflag default last", "", "TFLAG:999=0\nPRINTV 1/TFLAG:999", "", true},
		{"tflag default after", "", "TFLAG:1000=0\nPRINTV 1/TFLAG:1000", "", false},
		{"local override", "#LOCALSIZE 21\n", "LOCAL:20=0\nPRINTV 1/LOCAL:20", "", true},
		{"local bound", "#LOCALSIZE 20\n", "LOCAL:20=0\nPRINTV 1/LOCAL:20", "", false},
		{"local csv bound", "", "LOCAL:2=0\nPRINTV 1/LOCAL:2", "LOCAL,2\n", false},
		{"local csv valid", "", "LOCAL:1=0\nPRINTV 1/LOCAL:1", "LOCAL,2\n", true},
		{"flag csv bound", "", "FLAG:100=0\nPRINTV 1/FLAG:100", "FLAG,100\n", false},
		{"flag csv valid", "", "FLAG:99=0\nPRINTV 1/FLAG:99", "FLAG,100\n", true},
		{"tflag csv valid", "", "TFLAG:42=0\nPRINTV 1/TFLAG:42", "TFLAG,100\n", true},
		{"different element", "", "TFLAG:42=0\nPRINTV 1/TFLAG:43", "", false},
		{"dynamic write", "", "TFLAG:42=0\nTFLAG:FLAG:0=1\nPRINTV 1/TFLAG:42", "", false},
		{"overwrite", "", "TFLAG:42=0\nTFLAG:42=1\nPRINTV 1/TFLAG:42", "", false},
		{"call mutation", "", "TFLAG:42=0\nCALL OTHER\nPRINTV 1/TFLAG:42", "", false},
		{"missing branch", "", "IF FLAG:0\nTFLAG:42=0\nENDIF\nPRINTV 1/TFLAG:42", "", false},
	}
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range cases {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				source := "@MAIN\n" + tc.header + "SKIPDISP 0\n" + tc.body + "\nRETURN\n@OTHER\nTFLAG:42=1\nRETURN\n"
				if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0600); err != nil {
					t.Fatal(err)
				}
				if tc.csv != "" {
					if err := os.Mkdir(filepath.Join(root, "CSV"), 0700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(root, "CSV", "VariableSize.csv"), []byte(tc.csv), 0600); err != nil {
						t.Fatal(err)
					}
				}
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				got := false
				for _, d := range result.Diagnostics {
					if d.Code == "ERA146" {
						got = true
					}
				}
				if got != tc.want {
					t.Fatalf("ERA146=%v want %v: %+v", got, tc.want, result.Diagnostics)
				}
			})
		}
	}
}

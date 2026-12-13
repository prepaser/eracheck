package integration

import (
	"fmt"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestFormattedIncrementState(t *testing.T) {
	for _, tc := range []struct {
		name, expression, tail string
		want                   bool
	}{
		{"postcondition", `STRLENS(@"{USER_N++}")`, "IF USER_N==1\nUSER_R=2\nENDIF\nPRINTV 1/USER_N", false},
		{"real branch", `STRLENS(@"{USER_N++}")`, "IF USER_N==1\nUSER_R=1/0\nENDIF", true},
		{"unreachable branch", `STRLENS(@"{USER_N++}")`, "IF USER_N==0\nUSER_R=1/0\nENDIF", false},
		{"decrement", `STRLENS(@"{--USER_N}")`, "IF USER_N==0\nUSER_R=1/0\nENDIF\nPRINTV 1/USER_N", false},
		{"plain reference", `STRLENS(@"{USER_N}")`, "IF USER_N==1\nUSER_R=2\nENDIF\nPRINTV 1/USER_N", true},
		{"escaped marker", `STRLENS(@"\{USER_N++\}{1}")`, "PRINTV 1/USER_N", true},
		{"skipped call", `0 && STRLENS(@"{USER_N++}")`, "PRINTV 1/USER_N", true},
		{"skipped OR call", `1 || STRLENS(@"{USER_N++}")`, "PRINTV 1/USER_N", true},
		{"executed call", `1 && STRLENS(@"{USER_N++}")`, "PRINTV 1/USER_N", false},
		{"conditional call", `RAND(2) && STRLENS(@"{USER_N++}")`, "PRINTV 1/USER_N", false},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			for _, reduce := range []string{"NO", "YES"} {
				if reduce == "YES" && (tc.name == "real branch" || tc.name == "unreachable branch" || tc.name == "decrement") {
					continue
				}
				t.Run(tc.name+"/"+engine+"/"+reduce, func(t *testing.T) {
					root := t.TempDir()
					mustWriteFile(t, root+"/emuera.config", []byte("Reduce argument on load:"+reduce+"\nReduceArgumentOnLoad:"+reduce+"\n"), 0o600)
					source := fmt.Sprintf("@MAIN\n#DIM USER_N\n#DIM USER_R\nUSER_N=0\nUSER_R=%s\n%s\nRETURN\n", tc.expression, tc.tail)
					mustWriteFile(t, root+"/"+testMainFile, []byte(source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: "full"})
					if err != nil {
						t.Fatal(err)
					}
					found := false
					for _, d := range result.Diagnostics {
						found = found || d.Code == "ERA146"
					}
					if found != tc.want {
						t.Fatalf("ERA146=%t want %t: %+v", found, tc.want, result.Diagnostics)
					}
				})
			}
		}
	}
}

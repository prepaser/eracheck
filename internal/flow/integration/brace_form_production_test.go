package integration

import (
	"path/filepath"
	"strings"
	"testing"
)

const (
	stopTarget    = "USER_ID = 1\nUSER_TARGET '= \"USER_1\""
	aliveTarget   = "USER_ID = 2\nUSER_TARGET '= \"USER_2\""
	recurseTarget = "USER_ID = 3\nUSER_TARGET '= \"USER_3\""
)

func TestBraceFormProductionReturnability(t *testing.T) {
	for _, target := range []string{"USER_{USER_ID}", "%USER_TARGET%"} {
		for _, test := range []struct {
			name, setup, extra string
			unreachable        bool
		}{
			{"never returns", stopTarget, "", true},
			{"returns", aliveTarget, "", false},
			{"unknown", "", "", false},
			{"changed target", stopTarget + "\n" + aliveTarget, "", false},
			{"duplicate target", stopTarget, "@USER_1\nRETURN\n", false},
		} {
			t.Run(target+"/"+test.name, func(t *testing.T) {
				root := t.TempDir()
				source := "@USER_1\nQUIT\n@USER_2\nRETURN\n" + test.extra +
					"@MAIN\n#DIMS USER_TARGET\n#DIM USER_ID\n" + test.setup + "\nCALLFORM " + target + "\nPRINTL observed\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
				result, err := Analyze(root)
				if err != nil {
					t.Fatal(err)
				}
				line := strings.Count(source[:strings.Index(source, "PRINTL observed")], "\n") + 1
				if got := hasDiagnostic(result, "ERA200", line); got != test.unreachable {
					t.Fatalf("unreachable = %v, want %v: %#v", got, test.unreachable, result.Diagnostics)
				}
			})
		}
	}
}

func TestFormWrapperProductionReturnability(t *testing.T) {
	for _, command := range []string{"CALLFORM", "JUMPFORM"} {
		for _, target := range []string{"USER_{USER_ID}", "%USER_TARGET%"} {
			t.Run(command+target, func(t *testing.T) {
				for _, test := range []struct {
					name, setup, extra, intermediate string
					unreachable                      bool
				}{
					{name: "never returns", setup: stopTarget, unreachable: true},
					{name: "returns", setup: aliveTarget},
					{name: "unknown"},
					{name: "changed", setup: stopTarget + "\n" + aliveTarget},
					{name: "duplicate", setup: stopTarget, extra: "@USER_1\nRETURN\n"},
					{name: "conditional return", setup: stopTarget + "\nIF RAND:2\nRETURN\nENDIF"},
					{name: "unknown call", setup: stopTarget + "\nCALL UNKNOWN"},
					{name: "recursive return", setup: recurseTarget, extra: "@USER_3\nIF RAND:2\nRETURN\nENDIF\nCALL USER_3\n"},
					{name: "multiple wrappers", setup: stopTarget, intermediate: "@MID\nCALL WRAP\n", unreachable: true},
				} {
					t.Run(test.name, func(t *testing.T) {
						root := t.TempDir()
						caller := "WRAP"
						if test.intermediate != "" {
							caller = "MID"
						}
						source := "@USER_1\nQUIT\n@USER_2\nRETURN\n" + test.extra +
							"@WRAP\n#DIMS USER_TARGET\n#DIM USER_ID\n" + test.setup + "\n" + command + " " + target + "\n" +
							test.intermediate + "@MAIN\nCALL " + caller + "\nPRINTL observed\n"
						mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
						result, err := Analyze(root)
						if err != nil {
							t.Fatal(err)
						}
						line := strings.Count(source[:strings.Index(source, "PRINTL observed")], "\n") + 1
						if got := hasDiagnostic(result, "ERA200", line); got != test.unreachable {
							t.Fatalf("caller unreachable = %v, want %v: %#v", got, test.unreachable, result.Diagnostics)
						}
					})
				}
			})
		}
	}
}

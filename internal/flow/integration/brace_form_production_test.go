package integration

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestBraceFormProductionReturnability(t *testing.T) {
	for _, target := range []string{"{USER_TARGET}", "%USER_TARGET%"} {
		for _, test := range []struct {
			name, setup, extra string
			unreachable        bool
		}{
			{"never returns", `USER_TARGET '= "STOP"`, "", true},
			{"returns", `USER_TARGET '= "ALIVE"`, "", false},
			{"unknown", "", "", false},
			{"changed target", "USER_TARGET '= \"STOP\"\nUSER_TARGET '= \"ALIVE\"", "", false},
			{"duplicate target", `USER_TARGET '= "STOP"`, "@STOP\nRETURN\n", false},
		} {
			t.Run(target+"/"+test.name, func(t *testing.T) {
				root := t.TempDir()
				source := "@STOP\nQUIT\n@ALIVE\nRETURN\n" + test.extra +
					"@MAIN\n#DIMS USER_TARGET\n" + test.setup + "\nCALLFORM " + target + "\nPRINTL observed\n"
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
		for _, target := range []string{"{USER_TARGET}", "%USER_TARGET%"} {
			t.Run(command+target, func(t *testing.T) {
				for _, test := range []struct {
					name, setup, extra, intermediate string
					unreachable                      bool
				}{
					{name: "never returns", setup: `USER_TARGET '= "STOP"`, unreachable: true},
					{name: "returns", setup: `USER_TARGET '= "ALIVE"`},
					{name: "unknown"},
					{name: "changed", setup: "USER_TARGET '= \"STOP\"\nUSER_TARGET '= \"ALIVE\""},
					{name: "duplicate", setup: `USER_TARGET '= "STOP"`, extra: "@STOP\nRETURN\n"},
					{name: "conditional return", setup: "USER_TARGET '= \"STOP\"\nIF RAND:2\nRETURN\nENDIF"},
					{name: "unknown call", setup: "USER_TARGET '= \"STOP\"\nCALL UNKNOWN"},
					{name: "recursive return", setup: `USER_TARGET '= "RECURSE"`, extra: "@RECURSE\nIF RAND:2\nRETURN\nENDIF\nCALL RECURSE\n"},
					{name: "multiple wrappers", setup: `USER_TARGET '= "STOP"`, intermediate: "@MID\nCALL WRAP\n", unreachable: true},
				} {
					t.Run(test.name, func(t *testing.T) {
						root := t.TempDir()
						caller := "WRAP"
						if test.intermediate != "" {
							caller = "MID"
						}
						source := "@STOP\nQUIT\n@ALIVE\nRETURN\n" + test.extra +
							"@WRAP\n#DIMS USER_TARGET\n" + test.setup + "\n" + command + " " + target + "\n" +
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

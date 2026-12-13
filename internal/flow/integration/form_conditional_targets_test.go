package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestFormIdenticalConditionalTargets(t *testing.T) {
	for _, test := range []struct {
		name, expression string
		want             bool
	}{
		{"same", `USER_C ? "USER_F" # "USER_F"`, true},
		{"different", `USER_C ? "USER_F" # "USER_H"`, true},
		{"invalid branch", `USER_C ? "USER_F" # 1`, false},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM GLOBAL USER_G\n"), 0600)
				source := "@MAIN\n#DIM USER_C\n#DIM USER_Z\nUSER_Z=0\nUSER_G=0\nIF RAND:2\nUSER_C=0\nELSE\nUSER_C=1\nENDIF\nCALLFORM %(" + test.expression + ")%\nIF USER_G==1\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_F\nUSER_G=1\nRETURN\n@USER_H\nUSER_G=2\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil || hasDiagnostic(result, "ERA146", 13) != test.want {
					t.Fatalf("error=%v diagnostics=%+v", err, result.Diagnostics)
				}
			})
		}
	}
}

func TestFormChoiceCommonGlobalPost(t *testing.T) {
	for _, tc := range []struct {
		name, second, declarations  string
		wantCondition, wantDivision bool
	}{
		{"same post", "USER_G=1", "", true, true},
		{"different posts", "USER_G=2", "", false, true},
		{"missing post", "PRINTL nothing", "", false, true},
		{"shadowed global", "USER_G=1", "#DIM USER_G\n", false, false},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM GLOBAL USER_G\n"), 0600)
				source := "@MAIN\n#DIM USER_C\n#DIM USER_Z\n" + tc.declarations + "USER_Z=0\nUSER_G=0\nIF RAND:2\nUSER_C=0\nELSE\nUSER_C=1\nENDIF\nCALLFORM %(USER_C ? \"USER_F\" # \"USER_H\")%\nIF USER_G==1\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_F\nUSER_G=1\nRETURN\n@USER_H\n" + tc.second + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
				condition := 12
				if tc.declarations != "" {
					condition++
				}
				if err != nil || hasDiagnostic(result, "ERA200", condition) != tc.wantCondition || hasDiagnostic(result, "ERA146", condition+1) != tc.wantDivision {
					t.Fatalf("error=%v diagnostics=%+v", err, result.Diagnostics)
				}
			})
		}
	}
}

func TestFormChoiceConcatenatesLiteralAlternatives(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			name, expression, second string
			want                     bool
		}{
			{"prefix", `"USER_" + (USER_C ? "F" # "H")`, "@USER_H\nUSER_G=1\nRETURN\n", true},
			{"suffix", `(USER_C ? "USER" # "user") + "_F"`, "", true},
			{"different post", `"USER_" + (USER_C ? "F" # "H")`, "@USER_H\nUSER_G=2\nRETURN\n", false},
			{"missing target", `"USER_" + (USER_C ? "F" # "H")`, "", false},
			{"unknown fragment", `"USER_" + (USER_C ? "F" # USER_TARGET)`, "@USER_H\nUSER_G=1\nRETURN\n", false},
		} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM GLOBAL USER_G\n"), 0600)
				source := "@MAIN\n#DIM USER_C\n#DIM USER_Z\n#DIMS USER_TARGET\nUSER_Z=0\nUSER_G=0\nIF RAND:2\nUSER_C=0\nELSE\nUSER_C=1\nENDIF\nCALLFORM %(" + test.expression + ")%\nIF USER_G==1\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_F\nUSER_G=1\nRETURN\n" + test.second
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
				if err != nil || hasDiagnostic(result, "ERA200", 13) != test.want {
					t.Fatalf("condition proven = %v, want %v; error=%v diagnostics=%+v", hasDiagnostic(result, "ERA200", 13), test.want, err, result.Diagnostics)
				}
			})
		}
	}
}

func TestOptionalFormChoicesRequireEveryTarget(t *testing.T) {
	for _, tc := range []struct {
		name, second string
		want         bool
	}{
		{"present", "@USER_H\nUSER_G=1\nRETURN\n", true},
		{"different", "@USER_H\nUSER_G=2\nRETURN\n", false},
		{"missing", "", false},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM GLOBAL USER_G\n"), 0600)
				source := "@MAIN\n#DIM USER_C\n#DIM USER_Z\nUSER_Z=0\nUSER_G=0\nIF RAND:2\nUSER_C=0\nELSE\nUSER_C=1\nENDIF\nTRYCALLFORM %(USER_C ? \"USER_F\" # \"USER_H\")%\nIF USER_G==1\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_F\nUSER_G=1\nRETURN\n" + tc.second
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
				if err != nil || hasDiagnostic(result, "ERA200", 12) != tc.want {
					t.Fatalf("condition proven = %v, want %v; error=%v diagnostics=%+v", hasDiagnostic(result, "ERA200", 12), tc.want, err, result.Diagnostics)
				}
			})
		}
	}
}

func TestFormChoicesWithArgumentsAndVariableTargets(t *testing.T) {
	for _, tc := range []struct {
		name, setup, target, args, declarations, secondDecl string
		want                                                bool
	}{
		{"integer literal", "", `%(USER_C ? "USER_F" # "USER_H")%`, ",3", "#DIM USER_ARG\n", "#DIM USER_ARG\n", true},
		{"string literal", "", `%(USER_C ? "USER_F" # "USER_H")%`, `,"value"`, "#DIMS USER_ARG\n", "#DIMS USER_ARG\n", true},
		{"scalar argument", "", `%(USER_C ? "USER_F" # "USER_H")%`, ",USER_V", "#DIM USER_ARG\n", "#DIM USER_ARG\n", true},
		{"omitted default", "", `%(USER_C ? "USER_F" # "USER_H")%`, "", "#DIM USER_ARG\n", "#DIM USER_ARG\n", true},
		{"different argument types", "", `%(USER_C ? "USER_F" # "USER_H")%`, ",USER_V", "#DIM USER_ARG\n", "#DIMS USER_ARG\n", false},
		{"variable target", "#DIMS USER_TARGET\nIF USER_C\nUSER_TARGET '= \"USER_F\"\nELSE\nUSER_TARGET '= \"USER_H\"\nENDIF\n", `%USER_TARGET%`, ",USER_V", "#DIM USER_ARG\n", "#DIM USER_ARG\n", true},
		{"concatenated assignment", "#DIMS USER_TARGET\nUSER_TARGET '= \"USER_\" + (USER_C ? \"F\" # \"H\")\n", `%USER_TARGET%`, ",USER_V", "#DIM USER_ARG\n", "#DIM USER_ARG\n", true},
		{"conditional target incomplete", "#DIMS USER_TARGET\nUSER_TARGET '= \"USER_\" + (USER_C ? \"F\" # 1)\n", `%USER_TARGET%`, ",USER_V", "#DIM USER_ARG\n", "#DIM USER_ARG\n", false},
		{"variable target after loop", "#DIMS USER_TARGET\nUSER_TARGET '= \"USER_F\"\nWHILE USER_C\nUSER_TARGET '= \"USER_H\"\nWEND\n", `%USER_TARGET%`, ",USER_V", "#DIM USER_ARG\n", "#DIM USER_ARG\n", true},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM GLOBAL USER_G\n"), 0600)
				firstDefault, secondDefault := "1", "1"
				if strings.HasPrefix(tc.declarations, "#DIMS") {
					firstDefault = `"default"`
				}
				if strings.HasPrefix(tc.secondDecl, "#DIMS") {
					secondDefault = `"default"`
				}
				source := "@MAIN(USER_C)\n#DIM USER_C\n#DIM USER_V\n#DIM USER_Z\n" + tc.setup + "USER_V=3\nUSER_Z=0\nUSER_G=0\nCALLFORM " + tc.target + tc.args + "\nIF USER_G==1\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_F(USER_ARG=" + firstDefault + ")\n" + tc.declarations + "USER_G=1\nRETURN\n@USER_H(USER_ARG=" + secondDefault + ")\n" + tc.secondDecl + "USER_G=1\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
				line := 9 + strings.Count(tc.setup, "\n")
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
				if err != nil || hasDiagnostic(result, "ERA200", line) != tc.want {
					t.Fatalf("condition proven = %v, want %v; error=%v diagnostics=%+v", hasDiagnostic(result, "ERA200", line), tc.want, err, result.Diagnostics)
				}
			})
		}
	}
}

func TestFormChoiceRespectsCaseSensitiveNames(t *testing.T) {
	for _, test := range []struct {
		name, second string
		want         bool
	}{{"same post", "USER_G=1", true}, {"different post", "USER_G=2", false}} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Ignore case:NO\n"), 0600)
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM GLOBAL USER_G\n"), 0600)
			source := "@MAIN\n#DIM USER_C\n#DIM USER_Z\nUSER_Z=0\nUSER_G=0\nIF RAND:2\nUSER_C=0\nELSE\nUSER_C=1\nENDIF\nCALLFORM %(USER_C ? \"USER_F\" # \"user_f\")%\nIF USER_G==1\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_F\nUSER_G=1\nRETURN\n@user_f\n" + test.second + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
			if err != nil || hasDiagnostic(result, "ERA200", 12) != test.want {
				t.Fatalf("condition proven = %v, want %v; error=%v diagnostics=%+v", hasDiagnostic(result, "ERA200", 12), test.want, err, result.Diagnostics)
			}
		})
	}
}

func TestFormChoiceGlobalNumericCondition(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM GLOBAL USER_G\n#DIM GLOBAL USER_C\n"), 0600)
	source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nUSER_G=0\nIF RAND:2\nUSER_C=0\nELSE\nUSER_C=1\nENDIF\nCALLFORM %(USER_C ? \"USER_F\" # \"USER_H\")%\nIF USER_G==1\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_F\nUSER_G=1\nRETURN\n@USER_H\nUSER_G=1\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
	if err != nil || !hasDiagnostic(result, "ERA200", 11) || !hasDiagnostic(result, "ERA146", 12) {
		t.Fatalf("error=%v diagnostics=%+v", err, result.Diagnostics)
	}
}

func TestFormVariableChoiceGlobalCondition(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM GLOBAL USER_G\n#DIM GLOBAL USER_C\n"), 0600)
	source := "@MAIN\n#DIMS USER_TARGET\n#DIM USER_Z\nUSER_Z=0\nUSER_G=0\nIF USER_C\nUSER_TARGET '= \"USER_F\"\nELSE\nUSER_TARGET '= \"USER_H\"\nENDIF\nCALLFORM %USER_TARGET%\nIF USER_G==1\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_F\nUSER_G=1\nRETURN\n@USER_H\nUSER_G=1\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
	if err != nil || !hasDiagnostic(result, "ERA200", 12) || !hasDiagnostic(result, "ERA146", 13) {
		t.Fatalf("error=%v diagnostics=%+v", err, result.Diagnostics)
	}
}

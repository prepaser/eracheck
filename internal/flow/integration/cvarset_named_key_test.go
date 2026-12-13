package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCVarSetNamedIndexPrecedesFill(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			name, setup, command, want string
		}{
			{"dynamic missing", `USER_KEY '= "ABSENT"`, "CVARSET CFLAG,USER_KEY,1/USER_Z,0,1", "ERA156"},
			{"dynamic known", `USER_KEY '= "KNOWN"`, "CVARSET CFLAG,USER_KEY,1/USER_Z,0,1", "ERA146"},
			{"literal missing", "", `CVARSET CFLAG,"ABSENT",1/USER_Z,0,1`, "ERA156"},
			{"literal missing before bound", "", `CVARSET CFLAG,"ABSENT",1/USER_Z,-1,1`, "ERA156"},
			{"literal divide before key", "", `CVARSET CFLAG,"ABSENT",1/0,0,1`, "ERA146"},
			{"literal known", "", `CVARSET CFLAG,"KNOWN",1/USER_Z,0,1`, "ERA146"},
			{"bound first", `USER_KEY '= "ABSENT"`, "CVARSET CFLAG,USER_KEY,1/USER_Z,2,1", "ERA156"},
			{"numeric fill first", "", "CVARSET CFLAG,99999,1/USER_Z,0,1", "ERA146"},
		} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				dir := t.TempDir()
				if err := os.Mkdir(filepath.Join(dir, "CSV"), 0o755); err != nil {
					t.Fatal(err)
				}
				mustWriteFile(t, filepath.Join(dir, "CSV", "CFLAG.csv"), []byte("0,KNOWN\n"), 0o644)
				source := "@MAIN\n#DIM USER_Z\n#DIMS USER_KEY\nDELALLCHARA\nADDVOIDCHARA\nUSER_Z=0\n" + test.setup + "\n" + test.command + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				var codes []string
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Line == 8 {
						codes = append(codes, diagnostic.Code)
					}
				}
				if len(codes) != 1 || codes[0] != test.want {
					t.Fatalf("got %s, want %s: %+v", strings.Join(codes, ","), test.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestCVarSetOtherCharacterKeys(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			key, want string
		}{
			{"KNOWN", "ERA146"},
			{"ABSENT", "ERA156"},
		} {
			t.Run(engine+"/"+test.key, func(t *testing.T) {
				dir := t.TempDir()
				if err := os.Mkdir(filepath.Join(dir, "CSV"), 0o755); err != nil {
					t.Fatal(err)
				}
				mustWriteFile(t, filepath.Join(dir, "CSV", "ABL.csv"), []byte("2,KNOWN\n"), 0o644)
				source := "@MAIN\n#DIM USER_Z\n#DIMS USER_KEY\nDELALLCHARA\nADDVOIDCHARA\nUSER_Z=0\nUSER_KEY '= \"" + test.key + "\"\nCVARSET ABL,USER_KEY,1/USER_Z,0,1\nRETURN\n"
				mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				var codes []string
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Line == 8 {
						codes = append(codes, diagnostic.Code)
					}
				}
				if len(codes) != 1 || codes[0] != test.want {
					t.Fatalf("got %s, want %s: %+v", strings.Join(codes, ","), test.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestCVarSetAliasAvailability(t *testing.T) {
	for _, test := range []struct {
		engine, want string
	}{
		{"common", ""},
		{"emuera-em", "ERA146"},
		{"emuera-1824", "ERA156"},
	} {
		t.Run(test.engine, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "CSV"), 0o755); err != nil {
				t.Fatal(err)
			}
			mustWriteFile(t, filepath.Join(dir, "CSV", "ABL.csv"), []byte("0,KNOWN\n"), 0o644)
			mustWriteFile(t, filepath.Join(dir, "CSV", "ABL.als"), []byte("0,ALIAS\n"), 0o644)
			source := "@MAIN\n#DIM USER_Z\n#DIMS USER_KEY\nDELALLCHARA\nADDVOIDCHARA\nUSER_Z=0\nUSER_KEY '= \"ALIAS\"\nCVARSET ABL,USER_KEY,1/USER_Z,0,1\nRETURN\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: test.engine, World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			var codes []string
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Line == 8 {
					codes = append(codes, diagnostic.Code)
				}
			}
			if test.want == "" && len(codes) == 0 {
				return
			}
			if len(codes) != 1 || codes[0] != test.want {
				t.Fatalf("got %s, want %s: %+v", strings.Join(codes, ","), test.want, result.Diagnostics)
			}
		})
	}
}

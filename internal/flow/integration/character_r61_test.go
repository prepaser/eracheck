package integration

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCharacterKeyAndConstructionOrder(t *testing.T) {
	for _, test := range []struct {
		name, command, want string
	}{
		{"composite unknown", `CVARSET CFLAG,RESULTS+"",1/USER_Z,0,1`, ""},
		{"explicit target", `CVARSET CFLAG:0:0,"ABSENT",1/USER_Z,0,1`, "ERA156"},
		{"folded literal", `CVARSET CFLAG,"ABS"+"ENT",1/USER_Z,2,1`, "ERA156"},
		{"invalid expression", `CVARSET CFLAG,"ABSENT",STRLENS(1),0,1`, "ERA178"},
		{"invalid element", `CVARSET CFLAG,"ABSENT",USER_A:999,0,1`, "ERA138"},
		{"shared table", `CVARSET MAXBASE,"KNOWN",1/USER_Z,0,1`, "ERA146"},
		{"large name index", `CVARSET PALAM,"LARGE",1/USER_Z,0,1`, "ERA146"},
		{"name outside table", `CVARSET CFLAG,"TOO_FAR",1/USER_Z,0,1`, "ERA156"},
		{"negative alias", `CVARSET CFLAG,"ALIAS",1/USER_Z,0,1`, "ERA146"},
		{"character name", `CVARSET RELATION,"KNOWN",1/USER_Z,0,1`, "ERA146"},
		{"missing character name", `CVARSET RELATION,"ABSENT",1/USER_Z,0,1`, "ERA156"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "CSV"), 0o755); err != nil {
				t.Fatal(err)
			}
			mustWriteFile(t, filepath.Join(dir, "CSV", "BASE.csv"), []byte("0,KNOWN\n"), 0o644)
			mustWriteFile(t, filepath.Join(dir, "CSV", "CFLAG.csv"), []byte("0,KNOWN\n1500,TOO_FAR\n"), 0o644)
			mustWriteFile(t, filepath.Join(dir, "CSV", "CFLAG.als"), []byte("-1,ALIAS\n"), 0o644)
			mustWriteFile(t, filepath.Join(dir, "CSV", "Chara0.csv"), []byte("NO,0\nNAME,KNOWN\nCFLAG,0,0\n"), 0o644)
			mustWriteFile(t, filepath.Join(dir, "CSV", "PALAM.csv"), []byte("150,LARGE\n"), 0o644)
			source := "@MAIN\n#DIM USER_Z\n#DIM USER_A,2\nDELALLCHARA\nADDVOIDCHARA\nUSER_Z=0\n" + test.command + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			var codes []string
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Line == 7 {
					codes = append(codes, diagnostic.Code)
				}
			}
			if test.want == "" && len(codes) == 0 {
				return
			}
			if len(codes) != 1 || codes[0] != test.want {
				t.Fatalf("got %v, want %s: %+v", codes, test.want, result.Diagnostics)
			}
		})
	}
}

func TestDefaultCharacterArrayBounds(t *testing.T) {
	for _, test := range []struct {
		command, want string
	}{
		{"PRINTV CFLAG:0:999", ""},
		{"PRINTV CFLAG:0:1000", "ERA137"},
		{"PRINTV CFLAG:0:USER_I", "ERA138"},
		{"PRINTV SUMCARRAY(CFLAG:-1:999,0,1),1/USER_Z", "ERA146"},
	} {
		t.Run(test.command, func(t *testing.T) {
			dir := t.TempDir()
			mustMkdir(t, filepath.Join(dir, "ERB"), 0o755)
			mustMkdir(t, filepath.Join(dir, "CSV"), 0o755)
			source := "@MAIN\n#DIM USER_I\n#DIM USER_Z\nDELALLCHARA\nADDVOIDCHARA\nUSER_I=1000\nUSER_Z=0\n" + test.command + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(dir, "ERB", testMainFile), []byte(source), 0o644)
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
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
				t.Fatalf("got %v, want %s: %+v", codes, test.want, result.Diagnostics)
			}
		})
	}
}

func TestCVarSetLoadTimeKeyFailure(t *testing.T) {
	for _, test := range []struct {
		name, reduction, fill, want string
	}{
		{"load", "YES", "1", "ERA156"},
		{"construction first", "YES", "1/0", "ERA146"},
		{"runtime", "NO", "1", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "CSV"), 0o755); err != nil {
				t.Fatal(err)
			}
			mustWriteFile(t, filepath.Join(dir, "CSV", "CFLAG.csv"), []byte("0,KNOWN\n"), 0o644)
			mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("Reduce argument on load:"+test.reduction+"\nReduceArgumentOnLoad:"+test.reduction+"\n"), 0o644)
			source := "@MAIN\nIF 0\nCVARSET CFLAG,\"ABSENT\"," + test.fill + ",0,1\nENDIF\nRETURN\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			var codes []string
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Line == 3 && (diagnostic.Code == "ERA146" || diagnostic.Code == "ERA156") {
					codes = append(codes, diagnostic.Code)
				}
			}
			if test.want == "" && len(codes) == 0 {
				return
			}
			if len(codes) != 1 || codes[0] != test.want {
				t.Fatalf("got %v, want %s: %+v", codes, test.want, result.Diagnostics)
			}
		})
	}
}

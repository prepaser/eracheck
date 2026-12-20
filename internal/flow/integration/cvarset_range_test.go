package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCVarSetCharacterRangeRequiresProvenCount(t *testing.T) {
	for _, test := range []struct {
		name, prefix, args string
		want               bool
	}{
		{"unknown", "", "0, 0", false},
		{"empty-start", "DELALLCHARA\n", "0, 0", true},
		{"start-at-count", "DELALLCHARA\nADDVOIDCHARA\n", "1, 1", true},
		{"exclusive-end", "DELALLCHARA\nADDVOIDCHARA\n", "0, 1", false},
		{"end-outside", "DELALLCHARA\nADDVOIDCHARA\n", "0, 2", true},
		{"mutation", "DELALLCHARA\n", "USER_I++, 0", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte("@MAIN\n#DIM USER_I\n"+test.prefix+"CVARSET CFLAG, 0, 1, "+test.args+"\nRETURN\n"), 0o644)
			result, err := Analyze(dir)
			if err != nil {
				t.Fatal(err)
			}
			got := false
			for _, diagnostic := range result.Diagnostics {
				got = got || diagnostic.Code == "ERA156"
			}
			if got != test.want {
				t.Fatalf("ERA156 = %t, want %t: %#v", got, test.want, result.Diagnostics)
			}
		})
	}
}

func TestCVarSetDeclaredCharacterArrayNameWithNBSP(t *testing.T) {
	for _, name := range []string{"USER_CA", "USER\u00a0CA"} {
		for _, index := range []string{"-1", "3", "4", "2000"} {
			t.Run(name+"/"+index, func(t *testing.T) {
				dir := t.TempDir()
				mustWriteFile(t, filepath.Join(dir, "vars.erh"), []byte("\xef\xbb\xbf#DIM CHARADATA "+name+",4\n"), 0o644)
				source := "\xef\xbb\xbf@MAIN\n#DIM USER_I\n#DIM USER_L\nSKIPDISP 0\nDELALLCHARA\nADDVOIDCHARA\nUSER_I=" + index + "\nCVARSET " + name + ",USER_I,1\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
				mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				valid := index == "3"
				if hasDiagnostic(result, "ERA138", 8) == valid || hasDiagnostic(result, "ERA146", 10) != valid {
					t.Fatalf("unexpected first failure: %+v", result.Diagnostics)
				}
			})
		}
	}
}

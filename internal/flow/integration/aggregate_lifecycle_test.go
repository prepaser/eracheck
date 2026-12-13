package integration

import (
	"path/filepath"
	"testing"
)

func TestCharacterAggregateDoesNotUseFactsAcrossWrapperMutation(t *testing.T) {
	for _, mutation := range []string{"SWAPCHARA 0, 1", "DELCHARA 1"} {
		t.Run(mutation, func(t *testing.T) {
			source := "@MUTATE\n" + mutation + "\nRETURN\n@MAIN\n" +
				"#DIM OUT,2\n#DIM PLAIN,2\n" +
				"DELALLCHARA\nADDVOIDCHARA\nADDVOIDCHARA\n" +
				"VALUES:0:1 = 1\nVALUES:1:1 = 2\n" +
				"PLAIN:0 = 1\nPLAIN:1 = 2\n" +
				"CALL MUTATE\n" +
				"OUT:SUMCARRAY(VALUES:0:1, 0, 2) = 1\n" +
				"PLAIN:SUMARRAY(PLAIN, 0, 2) = 1\n"
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte("#DIM CHARADATA VALUES,2\n"), 0o644)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
			result, err := Analyze(root)
			if err != nil {
				t.Fatal(err)
			}
			characterLine := 15
			ordinaryLine := 16
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code != "ERA138" {
					continue
				}
				if diagnostic.Line == characterLine {
					t.Fatalf("stale CHARADATA value was certified: %#v", diagnostic)
				}
				if diagnostic.Line == ordinaryLine {
					return
				}
			}
			t.Fatalf("ordinary aggregate did not retain precision; diagnostics: %#v", result.Diagnostics)
		})
	}
}

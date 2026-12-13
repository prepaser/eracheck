package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCustomConstructionBeforeSkippedOutput(t *testing.T) {
	for _, test := range []struct {
		name, declarations, setup, statement string
		fault                                bool
	}{
		{"replace literal mode", "", "", `PRINTS REPLACE("a","a","x",1/0)`, true},
		{"getnum literal key", "#DIM USER_A,3\n", "", `PRINTV GETNUM(USER_A,"test",1/0)`, true},
		{"erdname literal key", "#DIM USER_A,3\n", "", `PRINTS ERDNAME(USER_A,0,1/0)`, true},
		{"getnum mutable key", "#DIM USER_A,3\n#DIMS USER_KEY\n", `USER_KEY '= "test"` + "\n", `PRINTV GETNUM(USER_A,USER_KEY,1/0)`, false},
		{"replace dynamic divisor", "#DIM USER_Z\n", "USER_Z=0\n", `PRINTS REPLACE("a","a","x",1/USER_Z)`, true},
		{"replace arithmetic divisor", "#DIM USER_Z\n", "USER_Z=0\n", `PRINTS REPLACE("a","a","x",1/(USER_Z+0))`, true},
		{"replace two local dependencies", "#DIM USER_Z\n#DIM USER_X\n", "USER_Z=1\nUSER_X=1\n", `PRINTS REPLACE("a","a","x",1/(USER_Z-USER_X))`, true},
		{"replace independent local", "#DIM USER_Z\n#DIM USER_X\n", "USER_Z=0\nUSER_X=1\n", `PRINTS REPLACE("a","a","x",1/USER_Z)` + "\n$LATER", true},
		{"replace earlier label", "#DIM USER_Z\n", "USER_Z=0\n$EARLIER\n", `PRINTS REPLACE("a","a","x",1/USER_Z)`, false},
		{"replace nonzero arithmetic divisor", "#DIM USER_Z\n#DIM USER_X\n", "USER_Z=0\nUSER_X=1\n", `PRINTS REPLACE("a","a","x",1/(USER_Z+USER_X))`, false},
		{"replace unknown arithmetic divisor", "#DIM USER_Z\n#DIM USER_X\n", "USER_Z=0\n", `PRINTS REPLACE("a","a","x",1/(USER_Z+USER_X))`, false},
		{"getnum dynamic divisor", "#DIM USER_A,3\n#DIM USER_Z\n", "USER_Z=0\n", `PRINTV GETNUM(USER_A,"test",1/USER_Z)`, true},
		{"erdname dynamic divisor", "#DIM USER_A,3\n#DIM USER_Z\n", "USER_Z=0\n", `PRINTS ERDNAME(USER_A,0,1/USER_Z)`, true},
		{"nonzero dynamic divisor", "#DIM USER_A,3\n#DIM USER_Z\n", "USER_Z=1\n", `PRINTV GETNUM(USER_A,"test",1/USER_Z)`, false},
		{"dynamic key and divisor", "#DIM USER_A,3\n#DIM USER_Z\n#DIMS USER_KEY\n", `USER_KEY '= "test"` + "\nUSER_Z=0\n", `PRINTV GETNUM(USER_A,USER_KEY,1/USER_Z)`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("ReduceArgumentOnLoad:NO\n"), 0o600)
			source := "@MAIN\n" + test.declarations + test.setup + "SKIPDISP 1\n" + test.statement + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA146"
			}
			if found != test.fault {
				t.Fatalf("construction division = %v, want %v: %+v", found, test.fault, result.Diagnostics)
			}
		})
	}
}

func TestCustomConstructionGlobalPrefix(t *testing.T) {
	for _, test := range []struct {
		name, setup string
		fault       bool
	}{
		{"global before divisor", "USER_G=1\nUSER_Z=0\n", true},
		{"global after divisor", "USER_Z=0\nUSER_G=1\n", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("ReduceArgumentOnLoad:NO\n"), 0o600)
			mustWriteFile(t, filepath.Join(dir, "global.erh"), []byte("#DIM GLOBAL USER_G\n"), 0o600)
			source := "@MAIN\n#DIM USER_Z\n" + test.setup + "SKIPDISP 1\n" + `PRINTS REPLACE("a","a","x",1/USER_Z)` + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA146"
			}
			if found != test.fault {
				t.Fatalf("construction division = %v, want %v: %+v", found, test.fault, result.Diagnostics)
			}
		})
	}
}

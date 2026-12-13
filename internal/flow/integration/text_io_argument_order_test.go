package integration

import (
	"github.com/prepaser/eracheck/internal/model"
	"os"
	"path/filepath"
	"testing"
)

func TestTextIOArgumentOrder(t *testing.T) {
	for _, test := range []struct {
		name, source       string
		em, legacy, common bool
	}{
		{"save-safe", "USER_X=0\nUSER_Y=SAVETEXT(\"x\",1/USER_X,++USER_X)", false, true, false},
		{"save-fault", "USER_X=1\nUSER_Y=SAVETEXT(\"x\",1/USER_X,--USER_X)", true, false, false},
		{"save-invalid", "USER_X=0\nUSER_Y=SAVETEXT(\"x\",-1,1/USER_X)", true, false, false},
		{"load-safe", "USER_X=0\nUSER_S '= LOADTEXT(1/USER_X,++USER_X)", false, true, false},
		{"load-fault", "USER_X=1\nUSER_S '= LOADTEXT(1/USER_X,--USER_X)", true, false, false},
		{"load-invalid", "USER_X=0\nUSER_S '= LOADTEXT(-1,1/USER_X)", true, false, false},
		{"command-safe", "USER_X=0\nSAVETEXT \"x\",1/USER_X,++USER_X", false, true, false},
		{"command-invalid", "USER_X=0\nSAVETEXT \"x\",-1,1/USER_X", true, false, false},
		{"command-fault", "USER_X=1\nSAVETEXT \"x\",1/USER_X,--USER_X", true, false, false},
		{"load-command-safe", "USER_X=0\nLOADTEXT 1/USER_X,++USER_X", false, true, false},
		{"load-command-fault", "USER_X=1\nLOADTEXT 1/USER_X,--USER_X", true, false, false},
		{"load-command-invalid", "USER_X=0\nLOADTEXT -1,1/USER_X", true, false, false},
		{"save-first-fault", "USER_X=0\nUSER_Y=SAVETEXT(TOSTR(1/USER_X),1,++USER_X)", true, true, true},
		{"save-no-third", "USER_X=0\nUSER_Y=SAVETEXT(\"x\",1/USER_X)", true, true, true},
		{"save-fourth-safe", "USER_X=0\nUSER_Y=SAVETEXT(\"x\",1/USER_X,0,++USER_X)", false, true, false},
		{"construction-failure", "USER_X=0\nUSER_Y=SAVETEXT(TOSTR(1/USER_X),SQRT(-1),++USER_X)", false, false, false},
	} {
		for _, engine := range []struct {
			name string
			want bool
		}{{"emuera-em", test.em}, {"emuera-1824", test.legacy}, {"common", test.common}} {
			t.Run(test.name+"/"+engine.name, func(t *testing.T) {
				root := t.TempDir()
				source := "@MAIN\n#DIM USER_X\n#DIM USER_Y\n#DIMS USER_S\n" + test.source + "\nRETURN\n"
				if err := os.WriteFile(filepath.Join(root, "main.ERB"), []byte(source), 0600); err != nil {
					t.Fatal(err)
				}
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine.name})
				if err != nil {
					t.Fatal(err)
				}
				got := hasDiagnostic(result, "ERA146", 6)
				if got != engine.want {
					t.Fatalf("ERA146=%t want %t: %#v", got, engine.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestConditionalNativeArgumentFrontiers(t *testing.T) {
	for _, test := range []struct {
		name, call string
		want       bool
	}{
		{"invalid-regex", `REGEXPMATCH("x","[",USER_N:(1/USER_X),USER_A)`, false},
		{"valid-regex", `REGEXPMATCH("x","x",USER_N:(1/USER_X),USER_A)`, true},
		{"rooted-path", `ENUMFILES("/","*",1/USER_X)`, false},
		{"current-path", `ENUMFILES(".","*",1/USER_X)`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_X\n#DIM USER_N,2\n#DIM USER_R\n#DIMS USER_A,2\nUSER_X=0\nUSER_R=" + test.call + "\nRETURN\n"
			if err := os.WriteFile(filepath.Join(root, "main.ERB"), []byte(source), 0600); err != nil {
				t.Fatal(err)
			}
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em"})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA146", 7); got != test.want {
				t.Fatalf("ERA146=%t want %t: %#v", got, test.want, result.Diagnostics)
			}
			if test.name == "invalid-regex" && !hasDiagnostic(result, "ERA178", 7) {
				t.Fatalf("missing invalid-pattern diagnostic: %#v", result.Diagnostics)
			}
			if test.name == "rooted-path" && !hasDiagnostic(result, "ERA214", 7) {
				t.Fatalf("missing invalid-path diagnostic: %#v", result.Diagnostics)
			}
		})
	}
}

func TestConditionalArgumentMutationDoesNotRetainStaleFacts(t *testing.T) {
	for _, call := range []string{
		`REGEXPMATCH("x",ARGS,USER_N:(++USER_X),USER_A)`,
		`ENUMFILES(ARGS,"*",++USER_X)`,
	} {
		t.Run(call, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN(ARGS)\n#DIM USER_X\n#DIM USER_N,2\n#DIM USER_R\n#DIMS USER_A,2\nUSER_X=0\nUSER_R=" + call + "\nPRINTV 1/USER_X\nRETURN\n"
			if err := os.WriteFile(filepath.Join(root, "main.ERB"), []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em"})
			if err != nil {
				t.Fatal(err)
			}
			if hasDiagnostic(result, "ERA146", 8) {
				t.Fatalf("conditional mutation retained stale fact: %#v", result.Diagnostics)
			}
		})
	}
}

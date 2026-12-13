package integration

import (
	"path/filepath"
	"reflect"
	"strconv"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestFormattedOutputOrderedFailures(t *testing.T) {
	for _, test := range []struct {
		name, statement string
		z               int
		want            []string
	}{
		{"division before conditional", `PRINTFORM {1/USER_Z}\@USER_Q?safe#safe\@{GETBIT(USER_N,64)}`, 0, []string{"ERA146"}},
		{"division before unknown conditional", `PRINTFORM {1/USER_Z}\@RAND:2?safe#safe\@{GETBIT(USER_N,64)}`, 0, []string{"ERA146"}},
		{"unknown conditional", `PRINTFORM {1/USER_N}\@RAND:2?{GETBIT(USER_N,64)}#safe\@`, 0, nil},
		{"division before call and bit", `PRINTFORM {USER_F()}{1/USER_Z}{GETBIT(USER_N,64)}`, 0, []string{"ERA146"}},
		{"width before call", `PRINTFORM {1,USER_W}{USER_F()}{1/USER_Z}`, 0, []string{"ERA156"}},
		{"width before unknown return", `PRINTFORM {1,USER_W}{USER_R()}{1/USER_Z}`, 0, []string{"ERA156"}},
		{"selected width after call", `PRINTFORM {USER_F()}\@USER_G?{1,USER_W}#ok\@`, 0, []string{"ERA156"}},
		{"selected builtin after call", `PRINTFORM {USER_F()}\@USER_G?{COLOR_FROMRGB(USER_N,256,0)}#ok\@`, 0, []string{"ERA178"}},
		{"skipped builtin after call", `PRINTFORM {USER_F()}\@USER_G?ok#{COLOR_FROMRGB(USER_N,256,0)}\@`, 0, nil},
		{"selected builtin after increment", `PRINTFORM {++USER_Q}\@USER_Q?%BARSTR(USER_N,0,1)%#ok\@`, 0, []string{"ERA178"}},
		{"skipped builtin after increment", `PRINTFORM {++USER_Q}\@USER_Q?ok#%BARSTR(USER_N,0,1)%\@`, 0, nil},
		{"second formatted division", `PRINTV STRLENS(@"{1}"),STRLENS(@"{1/USER_Z}")`, 0, []string{"ERA146"}},
		{"wrapped second formatted division", `PRINTV STRLENS(@"{1}")+1,STRLENS(@"{1/USER_Z}")`, 0, []string{"ERA146"}},
		{"builtin wrapped second formatted division", `PRINTV ABS(STRLENS(@"{1}")),STRLENS(@"{1/USER_Z}")`, 0, []string{"ERA146"}},
		{"selected second formatted division", `PRINTV STRLENS(@"{1}"),USER_Q?1#STRLENS(@"{1/USER_Z}")`, 0, []string{"ERA146"}},
		{"skipped second formatted division", `PRINTV STRLENS(@"{1}"),USER_Q?STRLENS(@"{1/USER_Z}")#1`, 0, nil},
		{"concatenated width before bit", `PRINTS @"{1,USER_W}"+@"{GETBIT(USER_N,64)}"`, 0, []string{"ERA156"}},
		{"quoted bit before division", `PRINTS @"{GETBIT(USER_N,64)}{1/USER_Z}"`, 0, []string{"ERA178"}},
		{"quoted bar", `PRINTS @"{1}%BARSTR(USER_N,0,1)%"`, 0, []string{"ERA178"}},
		{"literal between formatted values", `PRINTV 0,STRLENS(@"{1}"),1,STRLENS(@"{1/USER_Z}")`, 0, []string{"ERA146"}},
		{"second formatted width", `PRINTV STRLENS(@"{1}"),STRLENS(@"{1,USER_W}")`, 0, []string{"ERA156"}},
		{"increment before division", `PRINTV STRLENS(@"{++USER_Z}"),STRLENS(@"{1/USER_Z}")`, -1, []string{"ERA146"}},
		{"division before builtin", `PRINTV 1/USER_Z,GETBIT(USER_N,64)`, 0, []string{"ERA146"}},
		{"builtin before division", `PRINTV GETBIT(USER_N,64),1/USER_Z`, 0, []string{"ERA178"}},
		{"two failing builtins", `PRINTV GETBIT(USER_N,64),GETBIT(USER_N,65)`, 0, []string{"ERA178"}},
		{"array before builtin", `PRINTV USER_A:USER_I,GETBIT(USER_N,64)`, 0, []string{"ERA138"}},
		{"short circuit before division", `PRINTV (USER_N||GETBIT(USER_N,64))+1/USER_Z`, 0, []string{"ERA146"}},
		{"safe builtin before division", `PRINTV GETBIT(USER_N,1)+1/USER_Z`, 0, []string{"ERA146"}},
		{"safe repeated fields", `PRINTFORM {1/USER_N}{2/USER_N}{1/USER_N}`, 0, nil},
		{"mutated divisor between fields", `PRINTFORM {1/USER_N}{--USER_N}{1/USER_N}`, 0, []string{"ERA146"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\n"), 0o600)
			source := "@MAIN\n#DIM USER_N\n#DIM USER_Q\n#DIM USER_W\n#DIM USER_Z\n#DIM USER_I\n#DIM USER_A,3\nUSER_N=1\nUSER_Q=0\nUSER_W=-1\nUSER_Z=" + strconv.Itoa(test.z) + "\nUSER_I=99\nSKIPDISP 0\n" + test.statement + "\nRETURN\n@USER_F()\n#FUNCTION\nUSER_G=1\nRETURNF 1\n@USER_R()\n#FUNCTION\nRETURNF RAND:2\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			var actual []string
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Line == 14 {
					actual = append(actual, diagnostic.Code)
				}
			}
			if !reflect.DeepEqual(actual, test.want) {
				t.Fatalf("diagnostics = %v, want %v: %+v", actual, test.want, result.Diagnostics)
			}
		})
	}
}

func TestOutputAfterCompletingOperand(t *testing.T) {
	for _, test := range []struct {
		name, prefix string
		want         bool
	}{
		{"string addition", `"a"+"b"`, true},
		{"string comparison", `"a"=="b"`, true},
		{"string repeat", `"a"*2`, true},
		{"invalid string repeat", `"a"*10000`, false},
		{"random before bit", `GETBIT(RAND:2,1)`, true},
		{"random before invalid bit", `GETBIT(RAND:2,64)`, false},
		{"string length", `STRLENS("ab")`, true},
		{"positive random", `RAND:2`, true},
		{"string array", `USER_S:0`, true},
		{"failing builtin", `GETBIT(USER_N,64)`, false},
		{"failing array", `USER_S:99`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
				t.Run(engine, func(t *testing.T) {
					root := t.TempDir()
					source := "@MAIN\n#DIM USER_N\n#DIM USER_Z\n#DIMS USER_S,2\nUSER_N=1\nUSER_Z=0\nUSER_S:0 '= \"ok\"\nPRINTV " + test.prefix + ",1/USER_Z\nRETURN\n"
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
					if err != nil {
						t.Fatal(err)
					}
					if got := hasDiagnostic(result, "ERA146", 8); got != test.want {
						t.Fatalf("ERA146 = %v, want %v: %+v", got, test.want, result.Diagnostics)
					}
				})
			}
		})
	}
}

func TestCommonOutputFirstFailure(t *testing.T) {
	for _, test := range []struct {
		name, expression string
		want             []string
	}{
		{"same first bit", "GETBIT(USER_N,64),GETBIT(USER_N,65)", []string{"ERA178"}},
		{"earlier runtime division", "1/USER_Z,GETBIT(USER_N,64)", nil},
		{"later construction division", "GETBIT(USER_N,64),1/0", nil},
		{"later construction builtin", "GETBIT(USER_N,64),SQRT(-1)", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_N\n#DIM USER_Z\nUSER_N=1\nUSER_Z=0\nSKIPDISP 0\nPRINTV " + test.expression + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "common", World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			var actual []string
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Line == 7 {
					actual = append(actual, diagnostic.Code)
				}
			}
			if !reflect.DeepEqual(actual, test.want) {
				t.Fatalf("diagnostics = %v, want %v: %+v", actual, test.want, result.Diagnostics)
			}
		})
	}
}

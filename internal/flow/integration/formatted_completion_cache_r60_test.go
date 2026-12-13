package integration

import (
	"path/filepath"
	"reflect"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestRepeatedFormattedCompletionState(t *testing.T) {
	for _, tc := range []struct {
		name, statement string
		want            []string
	}{
		{"safe prefix", `STRLENS(@"{USER_N}"),STRLENS(@"{USER_N}"),STRLENS(@"{1/USER_Z}")`, []string{"ERA146"}},
		{"ordinary numeric tail", `STRLENS(@"a{USER_N}"),STRLENS(@"b{USER_N}"),1/USER_Z`, []string{"ERA146"}},
		{"mutation avoids ordinary failure", `STRLENS(@"{++USER_Z}"),1/USER_Z`, nil},
		{"mutation reaches ordinary failure", `STRLENS(@"{++USER_Z}"),1/(USER_Z-1)`, []string{"ERA146"}},
		{"repeated prefix mutation reaches failure", `STRLENS(@"a{USER_N}"),STRLENS(@"b{USER_N}"),STRLENS(@"{++USER_Z}"),1/(USER_Z-1)`, []string{"ERA146"}},
		{"repeated prefix mutation avoids failure", `STRLENS(@"a{USER_N}"),STRLENS(@"b{USER_N}"),STRLENS(@"{++USER_Z}"),1/USER_Z`, nil},
		{"distinct width failure", `STRLENS(@"a{USER_N,0}"),STRLENS(@"b{USER_N,USER_Z-1}"),GETBIT(USER_N,USER_B)`, []string{"ERA156"}},
		{"mutation reaches failure", `STRLENS(@"{1/USER_N}"),STRLENS(@"{1/USER_N}"),STRLENS(@"{--USER_N}"),STRLENS(@"{1/USER_N}")`, []string{"ERA146"}},
		{"different text and mutation", `STRLENS(@"a{1/USER_N}"),STRLENS(@"b{1/USER_N}"),STRLENS(@"{--USER_N}"),STRLENS(@"c{1/USER_N}")`, []string{"ERA146"}},
		{"mutation stays safe", `STRLENS(@"{1/USER_N}"),STRLENS(@"{1/USER_N}"),STRLENS(@"{++USER_N}"),STRLENS(@"{1/USER_N}")`, nil},
		{"different text stays safe", `STRLENS(@"a{1/USER_N}"),STRLENS(@"b{1/USER_N}"),STRLENS(@"{++USER_N}"),STRLENS(@"c{1/USER_N}")`, nil},
		{"first failure", `STRLENS(@"{1/USER_Z}"),STRLENS(@"{1/USER_Z}"),GETBIT(USER_N,USER_B)`, []string{"ERA146"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_N\n#DIM USER_Z\n#DIM USER_B\nUSER_N=1\nUSER_Z=0\nUSER_B=64\nSKIPDISP 0\nPRINTV " + tc.statement + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Line == 9 {
					got = append(got, diagnostic.Code)
				}
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("diagnostics = %v, want %v: %+v", got, tc.want, result.Diagnostics)
			}
		})
	}
}

func TestRepeatedFormattedCompletionAfterCall(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
	source := "@MAIN\nUSER_G=1\nSKIPDISP 0\nPRINTV STRLENS(@\"a{1/USER_G}\"),STRLENS(@\"b{1/USER_G}\"),STRLENS(@\"{USER_F()}\"),STRLENS(@\"c{1/USER_G}\")\nRETURN\n@USER_F()\n#FUNCTION\nUSER_G=0\nRETURNF 1\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
	if err != nil || !hasDiagnostic(result, "ERA146", 4) {
		t.Fatalf("missing failure after call: %v, %+v", err, result.Diagnostics)
	}
}

func TestFormattedCompletionCallMutationBeforeTail(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
	source := "@MAIN\nUSER_G=0\nSKIPDISP 0\nPRINTV STRLENS(@\"{USER_F()}\"),1/USER_G\nRETURN\n@USER_F()\n#FUNCTION\nUSER_G=1\nRETURNF 1\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
	if err != nil || hasDiagnostic(result, "ERA146", 4) {
		t.Fatalf("unexpected failure after call: %v, %+v", err, result.Diagnostics)
	}
}

package integration

import (
	"path/filepath"
	"reflect"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestSelectedFormattedBuiltinGuards(t *testing.T) {
	for _, test := range []struct {
		name, body string
		want       []string
	}{
		{"bar invalid", `\@USER_Q?%BARSTR(USER_N,0,1)%#ok\@`, []string{"ERA178"}},
		{"bar valid", `\@USER_Q?%BARSTR(USER_N,10,1)%#ok\@`, nil},
		{"bar skipped", `\@USER_Q?ok#%BARSTR(USER_N,0,1)%\@`, nil},
		{"rgb invalid", `\@USER_Q?{COLOR_FROMRGB(USER_N,256,0)}#ok\@`, []string{"ERA178"}},
		{"rgb valid", `\@USER_Q?{COLOR_FROMRGB(USER_N,2,0)}#ok\@`, nil},
		{"rgb skipped", `\@USER_Q?ok#{COLOR_FROMRGB(USER_N,256,0)}\@`, nil},
		{"format invalid", `\@USER_Q?%TOSTR(USER_N,"Q")%#ok\@`, []string{"ERA178"}},
		{"format valid", `\@USER_Q?%TOSTR(USER_N,"D2")%#ok\@`, nil},
		{"format skipped", `\@USER_Q?ok#%TOSTR(USER_N,"Q")%\@`, nil},
		{"repeated", `\@USER_Q?{COLOR_FROMRGB(USER_N,256,0)}#{COLOR_FROMRGB(USER_N,256,0)}\@{1/USER_Z}`, []string{"ERA178"}},
		{"earlier zero", `{1/USER_Z}\@USER_Q?%BARSTR(USER_N,0,1)%#ok\@`, []string{"ERA146"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			source := "@MAIN\n#DIM USER_N\n#DIM USER_Q\n#DIM USER_Z\nUSER_N=1\nUSER_Q=1\nUSER_Z=0\nSKIPDISP 0\nPRINTFORM " + test.body + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Line == 9 && (diagnostic.Code == "ERA146" || diagnostic.Code == "ERA178") {
					got = append(got, diagnostic.Code)
				}
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("got %v, want %v: %+v", got, test.want, result.Diagnostics)
			}
		})
	}
}

func TestOrdinaryFormattedBuiltinGuardBeforeDivision(t *testing.T) {
	dir := t.TempDir()
	source := "@MAIN\n#DIM USER_N\n#DIM USER_Z\nUSER_N=1\nUSER_Z=0\nSKIPDISP 0\nPRINTV STRLENS(@\"{GETBIT(USER_N,64)}\"),STRLENS(@\"{1/USER_Z}\")\nRETURN\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(dir, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Line == 7 && (diagnostic.Code == "ERA146" || diagnostic.Code == "ERA178") {
			got = append(got, diagnostic.Code)
		}
	}
	if !reflect.DeepEqual(got, []string{"ERA178"}) {
		t.Fatalf("got %v, want ERA178: %+v", got, result.Diagnostics)
	}
}

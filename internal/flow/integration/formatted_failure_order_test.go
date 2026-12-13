package integration

import (
	"path/filepath"
	"reflect"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestFormattedRuntimeFailureOrder(t *testing.T) {
	for _, test := range []struct {
		name, command string
		want          []string
	}{
		{"nested left", "PRINTFORM {GETBIT(USER_N,64)+1}{1/USER_Z}", []string{"ERA178"}},
		{"nested right", "PRINTFORM {1+GETBIT(USER_N,64)}{1/USER_Z}", []string{"ERA178"}},
		{"nested call", "PRINTFORM {ABS(GETBIT(USER_N,64))}{1/USER_Z}", []string{"ERA178"}},
		{"selected ternary", "PRINTFORM {USER_N?GETBIT(USER_N,64)#1}{1/USER_Z}", []string{"ERA178"}},
		{"zero before call", "PRINTFORM {1/USER_Z+GETBIT(USER_N,64)}", []string{"ERA146"}},
		{"call before zero", "PRINTFORM {GETBIT(USER_N,64)+1/USER_Z}", []string{"ERA178"}},
		{"zero denominator", "PRINTFORM {GETBIT(USER_N,64)/USER_Z}", []string{"ERA146"}},
		{"call denominator", "PRINTFORM {(1/USER_Z)/GETBIT(USER_N,64)}", []string{"ERA178"}},
		{"skipped call", "PRINTFORM {0&&GETBIT(USER_N,64)}{1/USER_Z}", []string{"ERA146"}},
		{"duplicate", "PRINTFORM {1+GETBIT(USER_N,64)}{1+GETBIT(USER_N,64)}", []string{"ERA178"}},
		{"selected formatted branch", `PRINTFORM \@USER_N?{1+GETBIT(USER_N,64)}#{1/USER_Z}\@`, []string{"ERA178"}},
		{"selected negative bit", `PRINTFORM \@USER_N?{GETBIT(USER_N,-1)}#safe\@`, []string{"ERA178"}},
		{"selected computed bit", `PRINTFORM \@USER_N?{GETBIT(USER_N,USER_Z-1)}#safe\@`, []string{"ERA178"}},
		{"selected valid bit", `PRINTFORM \@USER_N?{GETBIT(USER_N,USER_Z)}#safe\@{1/USER_Z}`, []string{"ERA146"}},
		{"skipped formatted branch", `PRINTFORM \@USER_Z?{1+GETBIT(USER_N,64)}#{1/USER_Z}\@`, []string{"ERA146"}},
		{"duplicate formatted alternatives", `PRINTFORM \@USER_N?{1+GETBIT(USER_N,64)}#{1+GETBIT(USER_N,64)}\@{1/USER_Z}`, []string{"ERA178"}},
		{"construction zero first", "PRINTFORM {1/0+GETBIT(USER_N,64)}", []string{"ERA146"}},
		{"construction zero last", "PRINTFORM {GETBIT(USER_N,64)+1/0}", []string{"ERA146"}},
		{"printv zero first", "PRINTV 1/USER_Z+GETBIT(USER_N,64)", []string{"ERA146"}},
		{"printv zero denominator", "PRINTV GETBIT(USER_N,64)/USER_Z", []string{"ERA146"}},
		{"printv call first", "PRINTV GETBIT(USER_N,64)+1/USER_Z", []string{"ERA178"}},
		{"printv selected ternary", "PRINTV (USER_N?GETBIT(USER_N,64)#1)+1/USER_Z", []string{"ERA178"}},
		{"printv skipped ternary", "PRINTV (USER_Z?GETBIT(USER_N,64)#1)+1/USER_Z", []string{"ERA146"}},
		{"printv zero before ternary", "PRINTV 1/USER_Z+(USER_N?GETBIT(USER_N,64)#1)", []string{"ERA146"}},
		{"printv selected logical", "PRINTV (USER_Z||GETBIT(USER_N,64))+1/USER_Z", []string{"ERA178"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			source := "@MAIN\n#DIM USER_N\n#DIM USER_Z\nUSER_N=1\nUSER_Z=0\nSKIPDISP 0\n" + test.command + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			var codes []string
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Line == 7 && (diagnostic.Code == "ERA146" || diagnostic.Code == "ERA178") {
					codes = append(codes, diagnostic.Code)
				}
			}
			if !reflect.DeepEqual(codes, test.want) {
				t.Fatalf("got %v, want %v: %+v", codes, test.want, result.Diagnostics)
			}
		})
	}
}

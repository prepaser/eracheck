package integration

import (
	"fmt"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestFormattedGuardStateAndSelection(t *testing.T) {
	for _, test := range []struct {
		name, command string
		b, q          int
		want          []string
	}{
		{"increment then invalid", `PRINTFORM {++USER_B}{GETBIT(USER_N,USER_B)}`, 63, 1, []string{"ERA178"}},
		{"valid then increment", `PRINTFORM {GETBIT(USER_N,USER_B)}{++USER_B}{GETBIT(USER_N,USER_B)}`, 63, 1, []string{"ERA178"}},
		{"selected field after increment", `PRINTFORM \@USER_Q?{GETBIT(USER_N,USER_B)}#ok\@{++USER_B}\@USER_Q?{GETBIT(USER_N,USER_B)}#ok\@`, 63, 1, []string{"ERA178"}},
		{"decrement to valid", `PRINTFORM {--USER_B}{GETBIT(USER_N,USER_B)}`, 64, 1, nil},
		{"argument increment", `PRINTFORM {GETBIT(USER_N,++USER_B)}`, 63, 1, []string{"ERA178"}},
		{"argument postincrement", `PRINTFORM {GETBIT(USER_N,USER_B++)}`, 63, 1, nil},
		{"argument postincrement invalid", `PRINTFORM {GETBIT(USER_N,USER_B++)}`, 64, 1, []string{"ERA178"}},
		{"argument decrement valid", `PRINTFORM {GETBIT(USER_N,--USER_B)}`, 64, 1, nil},
		{"unselected outer", `PRINTS USER_Q?@"{GETBIT(USER_N,USER_B)}"#@"{1}"`, 64, 0, nil},
		{"selected outer", `PRINTS USER_Q?@"{GETBIT(USER_N,USER_B)}"#@"{1}"`, 64, 1, []string{"ERA178"}},
		{"unselected opposite", `PRINTS USER_Q?@"{1}"#@"{GETBIT(USER_N,USER_B)}"`, 64, 1, nil},
		{"selected opposite", `PRINTS USER_Q?@"{1}"#@"{GETBIT(USER_N,USER_B)}"`, 64, 0, []string{"ERA178"}},
		{"literal unselected", `PRINTS 0?@"{GETBIT(USER_N,USER_B)}"#@"{1}"`, 64, 0, nil},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(test.name+"/"+engine, func(t *testing.T) {
				dir := t.TempDir()
				source := fmt.Sprintf("@MAIN\n#DIM USER_N\n#DIM USER_B\n#DIM USER_Q\nUSER_N=1\nUSER_B=%d\nUSER_Q=%d\nSKIPDISP 0\n%s\nRETURN\n", test.b, test.q, test.command)
				mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0600)
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				var got []string
				for _, d := range result.Diagnostics {
					if d.Line == 9 && d.Code == "ERA178" {
						got = append(got, d.Code)
					}
				}
				if !reflect.DeepEqual(got, test.want) {
					t.Fatalf("got %v, want %v: %+v", got, test.want, result.Diagnostics)
				}
			})
		}
	}
}

package integration

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestTrackedNumericBuiltinFailures(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct {
			expression string
			value      string
			want       string
		}{
			{`GETBIT(USER_N,USER_B)`, "64", "GETBIT"},
			{`GETBIT(USER_N,USER_B)`, "63", ""},
			{`SQRT(USER_B)`, "-1", "SQRT"},
			{`SQRT(USER_B)`, "0", ""},
			{`CBRT(USER_B)`, "-1", "CBRT"},
			{`LOG(USER_B)`, "0", "LOG"},
			{`LOG(USER_B)`, "1", ""},
			{`LOG10(USER_B)`, "0", "LOG10"},
			{`ABS(USER_B)`, "-9223372036854775807-1", "ABS"},
			{`POWER(2,USER_B)`, "63", "POWER"},
			{`POWER(2,USER_B)`, "62", ""},
			{`EXPONENT(USER_B)`, "44", "EXPONENT"},
			{`EXPONENT(USER_B)`, "43", ""},
			{`BARSTR(USER_N,USER_B,1)`, "0", "BARSTR"},
			{`BARSTR(USER_N,USER_B,1)`, "1", ""},
			{`BARSTR(USER_N,1,USER_B)`, "100", "BARSTR"},
			{`BARSTR(USER_N,1,USER_B)`, "99", ""},
		} {
			t.Run(engine+"/"+tc.expression+"/"+tc.value, func(t *testing.T) {
				dir := t.TempDir()
				source := fmt.Sprintf("@MAIN\n#DIM USER_N\n#DIM USER_B\nUSER_N=1\nUSER_B=%s\nPRINTV %s\nRETURN\n", tc.value, tc.expression)
				if strings.HasPrefix(tc.expression, "BARSTR") {
					source = strings.Replace(source, "PRINTV ", "PRINTS ", 1)
				}
				mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				found := false
				for _, d := range result.Diagnostics {
					found = found || d.Line == 6 && d.Code == "ERA178" && strings.Contains(d.Message, tc.want)
				}
				if found != (tc.want != "") {
					t.Fatalf("want %q, got %+v", tc.want, result.Diagnostics)
				}
			})
		}
	}
}

package integration

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestArrayCopyAndBitConstructionOrder(t *testing.T) {
	for _, test := range []struct {
		name, command string
		want          []string
		contains      string
	}{
		{"copy first name", `ARRAYCOPY "USER_MISSING","USER_OTHER"`, []string{"ERA156"}, "source"},
		{"copy missing before character", `ARRAYCOPY "USER_MISSING","CFLAG"`, []string{"ERA156"}, "source names"},
		{"copy character before missing", `ARRAYCOPY "CFLAG","USER_MISSING"`, []string{"ERA156"}, "source cannot"},
		{"copy later construction", `ARRAYCOPY "USER_MISSING",TOSTR(1/0)`, []string{"ERA146"}, ""},
		{"copy earlier construction", `ARRAYCOPY TOSTR(1/0),"USER_MISSING"`, []string{"ERA146"}, ""},
		{"copy computed literal", `ARRAYCOPY TOSTR(99),"USER_A"`, []string{"ERA156"}, "source"},
		{"bit first invalid", `SETBIT USER_A,64,65`, []string{"ERA156"}, "argument 2"},
		{"bit later construction", `SETBIT USER_A,64,1/0`, []string{"ERA146"}, ""},
		{"bit dynamic not evaluated", `SETBIT USER_A,64,1/USER_Z`, []string{"ERA156"}, "argument 2"},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(test.name+"/"+engine, func(t *testing.T) {
				dir := t.TempDir()
				source := "@MAIN\n#DIM USER_A,3\n#DIM USER_Z\nUSER_Z=0\n" + test.command + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				var codes []string
				var messages []string
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Line == 5 {
						codes = append(codes, diagnostic.Code)
						messages = append(messages, diagnostic.Message)
					}
				}
				if !reflect.DeepEqual(codes, test.want) || test.contains != "" && !strings.Contains(strings.Join(messages, " "), test.contains) {
					t.Fatalf("got %v (%v), want %v containing %q", codes, messages, test.want, test.contains)
				}
			})
		}
	}
}

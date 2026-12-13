package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCommandReferenceEvaluationFrontiers(t *testing.T) {
	tests := []struct {
		name, body, code string
		want, exact      bool
	}{
		{"sort character selector", "SORTCHARA CFLAG:(1/USER_X):0", "ERA146", false, false},
		{"sort element selector", "SORTCHARA CFLAG:0:(1/USER_X)", "ERA146", true, false},
		{"sort implicit character", "SORTCHARA CFLAG:(1/USER_X)", "ERA146", true, false},
		{"sort scalar character", "SORTCHARA NO:(1/USER_X)", "ERA146", false, false},
		{"sort declared character", "SORTCHARA USER_C:(1/USER_X):0", "ERA146", false, false},
		{"sort declared element", "SORTCHARA USER_C:0:(1/USER_X)", "ERA146", true, false},
		{"sort two-dimensional element", "SORTCHARA CDFLAG:0:(1/USER_X):0", "ERA146", true, false},
		{"sort missing folded two-dimensional selector", "SORTCHARA CDFLAG:(1/0):0", "ERA146", false, false},
		{"sort missing two-dimensional selector", "SORTCHARA CDFLAG:(1/USER_X):0", "ERA146", false, false},
		{"sort invalid order selector", "SORTCHARA CFLAG:(1/USER_X),INVALID", "ERA146", false, false},
		{"sort invalid order folded selector", "SORTCHARA CFLAG:(1/0),INVALID", "ERA146", true, false},
		{"sort invalid order method", "SORTCHARA CFLAG:(SQRT(1 ? -1 # USER_X)),INVALID", "ERA178", false, false},
		{"sort folded character", "SORTCHARA CFLAG:(1/0):0", "ERA146", true, false},
		{"sort constant tail", "SORTCHARA CFLAG,FORWARD,1/0", "ERA146", false, false},
		{"sort dynamic tail", "SORTCHARA CFLAG,FORWARD,1/USER_X", "ERA146", false, false},
		{"sort builtin tail", "SORTCHARA CFLAG,FORWARD,SQRT(-1)", "ERA178", false, false},
		{"sort function tail", "SORTCHARA CFLAG,FORWARD,USER_MISSING()", "ERA177", false, false},
		{"sort leading order", "SORTCHARA FORWARD,1/0", "ERA146", false, false},
		{"sort rejected target", "SORTCHARA USER_X,FORWARD,1/0", "ERA191", false, false},
		{"sort lexical tail", "SORTCHARA CFLAG,FORWARD,\"unfinished", "ERA155", true, false},
		{"sort skipped method", "SORTCHARA CFLAG:(SQRT(1 ? -1 # USER_X)):0", "ERA178", false, false},
		{"split selector", "SPLIT \"a\",\",\",USER_S:(1/USER_X)", "ERA146", false, false},
		{"split folded selector", "SPLIT \"a\",\",\",USER_S:(1/0)", "ERA146", true, false},
		{"split count selector", "SPLIT \"a\",\",\",USER_S,USER_X:(1/USER_X)", "ERA146", true, false},
		{"split source", "SPLIT TOSTR(1/USER_X),\",\",USER_S", "ERA146", true, false},
		{"split skipped method", "SPLIT \"a\",\",\",USER_S:(SQRT(1 ? -1 # USER_X))", "ERA178", false, false},
		{"html selector", "HTML_TAGSPLIT \"<b>a</b>\",USER_S:(1/USER_X)", "ERA146", false, false},
		{"html folded selector", "HTML_TAGSPLIT \"<b>a</b>\",USER_S:(1/0)", "ERA146", true, false},
		{"html count selector", "HTML_TAGSPLIT \"<b>a</b>\",USER_S,USER_X:(1/USER_X)", "ERA146", true, false},
		{"sort Kelvin order", "ARRAYSORT USER_A,BACK,1/0,1", "ERA146", false, false},
		{"sort Kelvin rejection", "ARRAYSORT USER_A,BACK,1/USER_X,1", "ERA156", true, false},
		{"sort lowercase order", "ARRAYSORT USER_A,back,1/USER_X,1", "ERA146", false, true},
		{"sort lowercase rejection", "ARRAYSORT USER_A,back,1/USER_X,1", "ERA156", true, true},
		{"sort uppercase order", "ARRAYSORT USER_A,BACK,1/USER_X,1", "ERA146", true, true},
		{"sort character lowercase order", "SORTCHARA CFLAG,back,1/0", "ERA191", false, true},
	}
	for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
		for _, reduction := range []string{"NO", "YES"} {
			for _, test := range tests {
				t.Run(engine+"/"+reduction+"/"+test.name, func(t *testing.T) {
					root := t.TempDir()
					config := "Reduce argument on load:" + reduction + "\n"
					if test.exact {
						config += "Ignore case:NO\nIgnoreCase:NO\n"
					}
					mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte(config), 0o600)
					mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM CHARADATA USER_C,3\n"), 0o600)
					source := "@MAIN\n#DIM USER_X\n#DIM USER_A,3\n#DIMS USER_S,4\nUSER_X=0\n" + test.body + "\n"
					mustWriteFile(t, filepath.Join(root, testMainFile), append([]byte{0xef, 0xbb, 0xbf}, []byte(source)...), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed"})
					if err != nil {
						t.Fatal(err)
					}
					found := false
					for _, diagnostic := range result.Diagnostics {
						found = found || diagnostic.Code == test.code
					}
					if found != test.want {
						t.Fatalf("%s = %t, want %t: %#v", test.code, found, test.want, result.Diagnostics)
					}
				})
			}
		}
	}
}

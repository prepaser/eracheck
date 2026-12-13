package integration

import (
	"path/filepath"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestCommandEvaluationOrder(t *testing.T) {
	cases := []struct {
		name, body string
		zero       bool
	}{
		{"discarded string mouse", "SKIPDISP 0\nINPUTS hello,TOSTR(1/USER_X)", false},
		{"discarded repeated string mouse", "SKIPDISP 0\nINPUTS hello,\"x\"*(1/USER_X)", false},
		{"discarded reverse repeated string mouse", "SKIPDISP 0\nINPUTS hello,(1/USER_X)*\"x\"", false},
		{"discarded string variable mouse", "SKIPDISP 0\nINPUTS hello,USER_NAME+TOSTR(1/USER_X)", false},
		{"numeric product mouse", "SKIPDISP 0\nINPUTS hello,2*(1/USER_X)", true},
		{"integer mouse", "SKIPDISP 0\nINPUTS hello,1/USER_X", true},
		{"bit observes previous write", "SETBIT USER_X,0,1/USER_X", false},
		{"bit first operand", "SETBIT USER_X,1/USER_X", true},
		{"bit final value", "SETBIT USER_X,0,USER_X\nPRINTV 1/(USER_X-3)", true},
		{"varset start first", "VARSET USER_A,1/USER_X,++USER_X", false},
		{"varset value after start", "VARSET USER_A,1/(USER_X-1),++USER_X", true},
		{"image second dimension first", "SKIPDISP 0\nPRINT_IMG \"a\",1/USER_X,++USER_X", false},
		{"image first dimension after second", "SKIPDISP 0\nPRINT_IMG \"a\",1/(USER_X-1),++USER_X", true},
		{"image unknown name and mutation", "SKIPDISP 0\nPRINT_IMG \"a\",USER_NAME,1/USER_X,++USER_X", false},
		{"image unknown name and stable dimensions", "SKIPDISP 0\nPRINT_IMG \"a\",USER_NAME,1/USER_X,0", true},
		{"image pixel dimension with mutation", "SKIPDISP 0\nPRINT_IMG \"a\",USER_NAME,1/USER_X,(++USER_X)px", false},
		{"image pixel dimension without mutation", "SKIPDISP 0\nPRINT_IMG \"a\",USER_NAME,1/USER_X,1px", true},
		{"image repeated string name and mutation", "SKIPDISP 0\nPRINT_IMG \"a\",\"b\"*1,1/USER_X,++USER_X", false},
		{"image repeated string name and stable dimensions", "SKIPDISP 0\nPRINT_IMG \"a\",\"b\"*1,1/USER_X,0", true},
		{"missing table", "DT_RELEASE \"t\"\nDT_COLUMN_OPTIONS \"t\",\"id\",default,1/USER_X", false},
		{"existing table", "DT_RELEASE \"t\"\nDT_CREATE \"t\"\nDT_COLUMN_OPTIONS \"t\",\"id\",default,1/USER_X", true},
		{"missing column", "DT_RELEASE \"t\"\nDT_CREATE \"t\"\nDT_COLUMN_OPTIONS \"t\",\"missing\",default,1/USER_X", false},
		{"created column", "DT_RELEASE \"t\"\nDT_CREATE \"t\"\nDT_COLUMN_ADD \"t\",\"value\",1\nDT_COLUMN_OPTIONS \"t\",\"value\",default,1/USER_X", true},
		{"removed column", "DT_RELEASE \"t\"\nDT_CREATE \"t\"\nDT_COLUMN_ADD \"t\",\"value\",1\nDT_COLUMN_REMOVE \"t\",\"value\"\nDT_COLUMN_OPTIONS \"t\",\"value\",default,1/USER_X", false},
		{"unknown column type", "DT_RELEASE \"t\"\nDT_CREATE \"t\"\nDT_COLUMN_ADD \"t\",\"value\",0\nDT_COLUMN_OPTIONS \"t\",\"value\",default,1/USER_X", false},
		{"for counter initialized", "FOR USER_X,1,1/USER_X\nNEXT", false},
		{"for end after initialization", "FOR USER_X,1,1/(USER_X-1)\nNEXT", true},
		{"shift invalid start", "ARRAYSHIFT USER_A,1,1/USER_X,-1", false},
		{"shift valid start", "ARRAYSHIFT USER_A,1,1/USER_X,0,1", true},
		{"sort invalid start", "ARRAYSORT USER_A,FORWARD,-1,1/USER_X", false},
		{"sort valid start", "ARRAYSORT USER_A,FORWARD,0,1/USER_X", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_X\n#DIM USER_A,2\n#DIMS USER_NAME\nUSER_X=0\n" + tc.body + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0644)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA042" {
					t.Fatalf("invalid declaration: %+v", diagnostic)
				}
				if diagnostic.Code == "ERA146" {
					found = true
				}
			}
			if found != tc.zero {
				t.Fatalf("ERA146 = %v, want %v: %+v", found, tc.zero, result.Diagnostics)
			}
		})
	}
}

package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCommandFailureFrontier(t *testing.T) {
	tests := []struct {
		name, body, code string
		want             bool
		emOnly           bool
	}{
		{"power exponent before target", "POWER USER_A:(1/USER_X),1,++USER_X", "ERA146", false, false},
		{"power target after exponent", "POWER USER_A:(1/(USER_X-1)),1,++USER_X", "ERA146", true, false},
		{"power target index", "POWER USER_A:(USER_X+2),++USER_X,1", "ERA138", true, false},
		{"power domain", "POWER USER_A:(1/USER_X),0,-1", "ERA146", false, false},
		{"power valid domain", "POWER USER_A:(1/USER_X),0,1", "ERA146", true, false},
		{"power type before reduction", "POWER USER_A:(1/0),\"bad\",1", "ERA146", false, false},
		{"power reduction", "POWER USER_A:(1/0),1,1", "ERA146", true, false},
		{"bit mutation", "SETBIT USER_X,0,USER_A:(USER_X-1)", "ERA138", false, false},
		{"bit mutation exposes index", "SETBIT USER_X,0,USER_A:(USER_X+2)", "ERA138", true, false},
		{"bit invalid", "USER_LIMIT=64\nSETBIT USER_X,USER_LIMIT,USER_A:(USER_Y-1)", "ERA138", false, false},
		{"bit valid", "USER_LIMIT=0\nSETBIT USER_X,USER_LIMIT,USER_A:(USER_Y-1)", "ERA138", true, false},
		{"bit rejected during construction", "SETBIT USER_X,USER_A:(USER_X-1),64", "ERA138", false, false},
		{"full array", "USER_X=-1\nVARSET USER_A:USER_X,7", "ERA138", false, false},
		{"dynamic full array", "USER_X=-1\nUSER_LIMIT=3\nVARSET USER_A:USER_X,7,0,USER_LIMIT", "ERA138", false, false},
		{"dynamic partial array", "USER_X=-1\nUSER_LIMIT=2\nVARSET USER_A:USER_X,7,0,USER_LIMIT", "ERA138", true, false},
		{"whole array shift", "USER_X=-1\nARRAYSHIFT USER_A:USER_X,1,0,0,3", "ERA138", false, false},
		{"fixed reference selector", "VARSET USER_A:(1/USER_X),7", "ERA146", true, false},
		{"character array shift", "DELALLCHARA\nADDVOIDCHARA\nUSER_X=-1\nARRAYSHIFT USER_C:0:USER_X,1,0,0,2", "ERA138", false, false},
		{"character reference selector", "DELALLCHARA\nADDVOIDCHARA\nUSER_X=0\nARRAYSHIFT USER_C:(1/USER_X):0,1,0,0,2", "ERA146", true, false},
		{"character range rejects fill", "DELALLCHARA\nADDVOIDCHARA\nUSER_X=0\nCVARSET USER_C,0,1/USER_X,1,1", "ERA146", false, false},
		{"character range reaches fill", "DELALLCHARA\nADDVOIDCHARA\nUSER_X=0\nCVARSET USER_C,0,1/USER_X,0,1", "ERA146", true, false},
		{"character range rejects index", "DELALLCHARA\nADDVOIDCHARA\nUSER_X=0\nCVARSET USER_C,0,USER_A:(USER_X-1),-1,1", "ERA138", false, false},
		{"shift rejects start", "ARRAYSHIFT USER_A,1,USER_A:(USER_X-1),-1,1", "ERA138", false, false},
		{"sort accepts start", "ARRAYSORT USER_A,FORWARD,0,USER_A:(USER_X-1)", "ERA138", true, false},
		{"swap rejected type", "SWAP USER_A:(1/USER_X),USER_B:0", "ERA146", false, false},
		{"swap valid type", "SWAP USER_A:(1/USER_X),USER_A:0", "ERA146", true, false},
		{"swap reduction precedes type", "SWAP USER_A:(1/0),USER_B:0", "ERA146", true, false},
		{"swap ignores extra expression", "SWAP USER_A,USER_A,1/USER_X", "ERA146", false, false},
		{"swap warns about extra expression", "SWAP USER_A,USER_A,1/USER_X", "ERA192", true, false},
		{"swap ignores extra index", "SWAP USER_A,USER_A,USER_A:(USER_X-1)", "ERA138", false, false},
		{"swap reduces extra expression", "SWAP USER_A,USER_A,1/0", "ERA146", true, false},
		{"missing table", "DT_RELEASE \"t\"\nDT_COLUMN_OPTIONS \"t\",\"id\",default,USER_A:(USER_X-1)", "ERA138", false, true},
		{"existing table", "DT_RELEASE \"t\"\nDT_CREATE \"t\"\nDT_COLUMN_OPTIONS \"t\",\"id\",default,USER_A:(USER_X-1)", "ERA138", true, true},
		{"numeric image method", "PRINT_IMG ABS(1/USER_X)", "ERA146", false, true},
		{"numeric image stops dimension", "PRINT_IMG ABS(USER_LIMIT),1/USER_X", "ERA146", false, true},
		{"numeric image with declared dimension", "USER_Y=1\nPRINT_IMG ABS(1/USER_X),USER_Y", "ERA146", false, true},
		{"numeric image stops declared and dynamic dimensions", "USER_Y=1\nPRINT_IMG ABS(USER_Y),USER_Y,1/USER_X", "ERA146", false, true},
		{"numeric image stops dimension index", "USER_Y=1\nPRINT_IMG ABS(USER_A:(USER_X-1)),USER_Y", "ERA138", false, true},
		{"numeric image expression with declared dimension", "USER_Y=1\nPRINT_IMG 1/USER_X,USER_Y", "ERA146", false, true},
		{"numeric image unknown composite dimension type", "USER_Y=1\nPRINT_IMG ABS(1/USER_X),USER_Y+1", "ERA146", false, true},
		{"numeric image unknown dimension blocks later dimension", "USER_Y=1\nPRINT_IMG ABS(USER_Y),USER_Y+1,1/USER_X", "ERA146", false, true},
		{"numeric image unknown dimension type", "PRINT_IMG ABS(1/USER_X),USER_FN()\nRETURN\n@USER_FN\n#FUNCTION\nRETURNF 1", "ERA146", false, true},
		{"numeric image variable selector", "PRINT_IMG USER_A:(1/USER_X)", "ERA146", true, true},
		{"numeric image variable selector with declared dimension", "USER_Y=1\nPRINT_IMG USER_A:(1/USER_X),USER_Y", "ERA146", true, true},
		{"numeric image evaluates string name", "PRINT_IMG ABS(USER_Y),TOSTR(1/USER_X),USER_Y", "ERA146", true, true},
		{"numeric image evaluates string variable selector", "PRINT_IMG ABS(USER_Y),USER_B:(1/USER_X),USER_Y", "ERA146", true, true},
		{"numeric image does not reduce dimension", "PRINT_IMG ABS(USER_Y),USER_Y,1/0", "ERA146", false, true},
		{"string image method", "PRINT_IMG TOSTR(1/USER_X)", "ERA146", true, true},
		{"image without reduction", "PRINT_IMG ABS(1/0)", "ERA146", false, true},
	}
	for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
		for _, test := range tests {
			if test.emOnly && engine != "emuera-em" {
				continue
			}
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				dir := t.TempDir()
				erb := filepath.Join(dir, "ERB")
				mustMkdirAll(t, erb, 0o755)
				mustWriteFile(t, filepath.Join(erb, "global.erh"), []byte("#DIM CHARADATA USER_C,2\n"), 0o644)
				source := "@SYSTEM_TITLE\n#DIM USER_X\n#DIM USER_Y\n#DIM USER_LIMIT\n#DIM USER_A,3\n#DIMS USER_B,3\nUSER_X=0\nUSER_Y=0\nSKIPDISP 0\n" + test.body + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(erb, testMainFile), []byte(source), 0o644)
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine})
				if err != nil {
					t.Fatal(err)
				}
				found := false
				for _, diagnostic := range result.Diagnostics {
					found = found || diagnostic.Code == test.code
				}
				if found != test.want {
					t.Fatalf("%s = %t, want %t: %+v", test.code, found, test.want, result.Diagnostics)
				}
			})
		}
	}
}

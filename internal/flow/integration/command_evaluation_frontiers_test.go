package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCommandFrontiers(t *testing.T) {
	tests := []struct {
		name, body, code, engine, reduction string
		want                                bool
	}{
		{"bit type before target", `SETBIT USER_B:(1/0),0`, "ERA146", "", "", false},
		{"bit target", `SETBIT USER_A:(1/0),0`, "ERA146", "", "", true},
		{"varset range type", `VARSET USER_A:(1/0),0,"bad"`, "ERA146", "", "", false},
		{"for range type", "FOR USER_X,1/0,\"bad\"\nNEXT", "ERA146", "", "", false},
		{"for untyped start", "FOR USER_X,\"bad\",1/0\nNEXT", "ERA146", "", "", true},
		{"for extra type", "FOR USER_X,1/0,2,1,\"bad\"\nNEXT", "ERA146", "", "", true},
		{"shift type", `ARRAYSHIFT USER_A,"bad",1/0`, "ERA146", "", "", false},
		{"shift rank dynamic", `ARRAYSHIFT USER_A2,1/USER_X,0`, "ERA146", "", "", false},
		{"shift rank folded", `ARRAYSHIFT USER_A2,1/0,0`, "ERA146", "", "", true},
		{"shift rank valid", `ARRAYSHIFT USER_A,1/USER_X,0`, "ERA146", "", "", true},
		{"shift fill type", `ARRAYSHIFT USER_A,1/USER_X,"bad"`, "ERA146", "", "", false},
		{"cvarset type", `CVARSET USER_C,0,1/0,"bad"`, "ERA146", "", "", false},
		{"cvarset target", `CVARSET USER_A,0,1/USER_X`, "ERA146", "", "", false},
		{"cvarset target folded", `CVARSET USER_A,0,1/0`, "ERA146", "", "", true},
		{"remove rank", `ARRAYREMOVE USER_A2,1/USER_X,1`, "ERA146", "", "", false},
		{"remove rank folded", `ARRAYREMOVE USER_A2,1/0,1`, "ERA146", "", "", true},
		{"remove rank valid", `ARRAYREMOVE USER_A,1/USER_X,1`, "ERA146", "", "", true},
		{"shift rank index", `ARRAYSHIFT USER_A2,1,USER_A:(USER_X-1)`, "ERA138", "", "", false},
		{"shift valid index", `ARRAYSHIFT USER_A,1,USER_A:(USER_X-1)`, "ERA138", "", "", true},
		{"remove rank index", `ARRAYREMOVE USER_A2,USER_A:(USER_X-1),1`, "ERA138", "", "", false},
		{"remove valid index", `ARRAYREMOVE USER_A,USER_A:(USER_X-1),1`, "ERA138", "", "", true},
		{"sort rank index", `ARRAYSORT USER_A2,FORWARD,0,USER_A:(USER_X-1)`, "ERA138", "", "", false},
		{"sort valid index", `ARRAYSORT USER_A,FORWARD,0,USER_A:(USER_X-1)`, "ERA138", "", "", true},
		{"cvarset target index", `CVARSET USER_A,0,USER_A:(USER_X-1)`, "ERA138", "", "", false},
		{"cvarset valid index", "DELALLCHARA\nADDVOIDCHARA\nUSER_X=0\nCVARSET USER_C,0,USER_A:(USER_X-1)", "ERA138", "", "", true},
		{"sort negative start", `ARRAYSORT USER_A,FORWARD,-1,1/0`, "ERA146", "", "", false},
		{"sort valid start", `ARRAYSORT USER_A,FORWARD,0,1/0`, "ERA146", "", "", true},
		{"sort count type before literal start", `ARRAYSORT USER_A,FORWARD,1/0,"bad"`, "ERA146", "", "", false},
		{"sort count type before dynamic start", `ARRAYSORT USER_A,FORWARD,1/USER_X,"bad"`, "ERA146", "", "", false},
		{"sort start type before count", `ARRAYSORT USER_A,FORWARD,"bad",1/0`, "ERA146", "", "", false},
		{"sort type before dynamic target", `ARRAYSORT USER_A:(1/USER_X),FORWARD,"bad"`, "ERA146", "", "", false},
		{"sort type after folded target", `ARRAYSORT USER_A:(1/0),FORWARD,"bad"`, "ERA146", "", "", true},
		{"sort rank", `ARRAYSORT USER_A2,FORWARD,1/0,1`, "ERA146", "", "", false},
		{"sort order", `ARRAYSORT USER_A,INVALID,1/0,1`, "ERA146", "", "", false},
		{"sort omitted order", `ARRAYSORT USER_A,,1/0,1`, "ERA146", "", "", false},
		{"sort nonidentifier order", `ARRAYSORT USER_A,1/0`, "ERA146", "", "", false},
		{"sort omitted order dynamic", `ARRAYSORT USER_A,,1/USER_X,1`, "ERA146", "", "", false},
		{"sort target", `ARRAYSORT USER_A:(1/0),FORWARD,0,1`, "ERA146", "", "", true},
		{"times factor", `TIMES USER_X,2/0`, "ERA146", "", "", false},
		{"times dynamic factor", `TIMES USER_X,2/USER_X`, "ERA146", "", "", false},
		{"times factor index", `TIMES USER_X,2/USER_A:(USER_X-1)`, "ERA138", "", "", false},
		{"times target", `TIMES USER_A:(1/0),2`, "ERA146", "", "", true},
		{"times dynamic target", `TIMES USER_A:(1/USER_X),2`, "ERA146", "", "", true},
		{"image rejected string", `PRINT_IMG "x",1,TOSTR(1/USER_X)`, "ERA146", "emuera-em", "YES", false},
		{"image rejected string folded", `PRINT_IMG "x",1,TOSTR(1/0)`, "ERA146", "emuera-em", "YES", true},
		{"image rejected string no reduction", `PRINT_IMG "x",1,TOSTR(1/0)`, "ERA146", "emuera-em", "NO", false},
		{"image fourth dimension", `PRINT_IMG "x",1,1,1,1/0`, "ERA146", "emuera-em", "YES", false},
		{"image third dimension", `PRINT_IMG "x",1,1,1/0`, "ERA146", "emuera-em", "YES", true},
		{"image method no reduction", `PRINT_IMG ABS(1/0)`, "ERA146", "emuera-em", "NO", false},
		{"image method reduction", `PRINT_IMG ABS(1/0)`, "ERA146", "emuera-em", "YES", true},
		{"image literal dimension no reduction", `PRINT_IMG 1,1/USER_X`, "ERA146", "emuera-em", "NO", true},
		{"image literal dimension reduction", `PRINT_IMG 1,1/USER_X`, "ERA146", "emuera-em", "YES", true},
		{"image method dimension no reduction", `PRINT_IMG 1/1,1/USER_X`, "ERA146", "emuera-em", "NO", false},
		{"image method dimension reduction", `PRINT_IMG 1/1,1/USER_X`, "ERA146", "emuera-em", "YES", true},
		{"image lowercase pixel literal", `PRINT_IMG "x",1px,1/USER_X`, "ERA146", "emuera-em", "NO", true},
		{"image uppercase pixel literal", `PRINT_IMG "x",1PX,1/USER_X`, "ERA146", "emuera-em", "NO", true},
		{"image pixel expression", `PRINT_IMG "x",(1+1)px,1/USER_X`, "ERA146", "emuera-em", "NO", true},
		{"image pixel variable", `PRINT_IMG "x",USER_X px,1/USER_X`, "ERA146", "emuera-em", "NO", true},
		{"image uppercase pixel before fold", `PRINT_IMG "x",1PX,1/0`, "ERA146", "emuera-em", "YES", true},
		{"image pixel expression before fold", `PRINT_IMG "x",(1+1)px,1/0`, "ERA146", "emuera-em", "YES", true},
		{"image pixel variable before fold", `PRINT_IMG "x",USER_X px,1/0`, "ERA146", "emuera-em", "YES", true},
		{"image pixel folded fault", `PRINT_IMG "x",(1/0)px`, "ERA146", "emuera-em", "YES", true},
		{"image pixel runtime fault", `PRINT_IMG "x",(1/USER_X)px`, "ERA146", "emuera-em", "NO", true},
		{"image pixel index fault", `PRINT_IMG "x",USER_A:(USER_X-1)px`, "ERA138", "emuera-em", "NO", true},
		{"image pixel mutation before fault", `PRINT_IMG "x",1/USER_X,(++USER_X)px`, "ERA146", "emuera-em", "NO", false},
		{"image pixel mutation after fault", `PRINT_IMG "x",(++USER_X)px,1/USER_X`, "ERA146", "emuera-em", "NO", true},
		{"image name pixel before fold", `PRINT_IMG (1/0)px,1/0`, "ERA146", "emuera-em", "YES", false},
		{"image pixel name before fold", `PRINT_IMG 1px,1/0`, "ERA146", "emuera-em", "YES", false},
		{"image pixel name before runtime", `PRINT_IMG 1px,1/USER_X`, "ERA146", "emuera-em", "NO", false},
		{"image identifier ending px", `PRINT_IMG "x",USER_BPX,1/USER_X`, "ERA146", "emuera-em", "NO", true},
		{"image string identifier ending px", `PRINT_IMG "x",1,USER_BPX,1/0`, "ERA146", "emuera-em", "NO", false},
	}
	for _, test := range tests {
		engines := []string{"emuera-em", "emuera-1824", "common"}
		if test.engine != "" {
			engines = []string{test.engine}
		}
		for _, engine := range engines {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				root := t.TempDir()
				erb := filepath.Join(root, "ERB")
				mustMkdirAll(t, erb, 0o755)
				mustWriteFile(t, filepath.Join(erb, "global.erh"), []byte("#DIM CHARADATA USER_C,2\n"), 0o644)
				if test.reduction != "" {
					mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:"+test.reduction+"\n"), 0o600)
				}
				source := "@SYSTEM_TITLE\n#DIM USER_X\n#DIM USER_A,3\n#DIM USER_A2,3,3\n#DIMS USER_B,3\n#DIMS USER_BPX\nUSER_X=0\nSKIPDISP 0\n" + test.body + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(erb, testMainFile), []byte(source), 0o644)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine})
				if err != nil {
					t.Fatal(err)
				}
				found, primary := false, false
				for _, diagnostic := range result.Diagnostics {
					found = found || diagnostic.Code == test.code
					primary = primary || diagnostic.Code == "ERA156"
				}
				if found != test.want {
					t.Fatalf("%s = %t, want %t: %+v", test.code, found, test.want, result.Diagnostics)
				}
				switch test.name {
				case "bit type before target", "varset range type", "for range type", "shift type", "shift rank dynamic", "shift fill type", "cvarset type", "cvarset target", "remove rank", "sort negative start", "sort rank", "sort order", "sort count type before literal start", "sort count type before dynamic start", "sort start type before count", "sort type before dynamic target", "sort type after folded target", "image rejected string", "image fourth dimension", "image string identifier ending px":
					if !primary {
						t.Fatalf("missing ERA156: %+v", result.Diagnostics)
					}
				}
			})
		}
	}
}

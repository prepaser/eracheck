package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestDefaultExpressionResultTypes(t *testing.T) {
	for _, test := range []struct{ parameter, expression string }{
		{"ARG", "USER_S==USER_T"},
		{"ARG", "USER_S<USER_T"},
		{"ARG", "(USER_S==USER_T)+1"},
		{"ARG", "1?USER_S==USER_T#1"},
		{"ARGS", "USER_S*2"},
		{"ARGS", "2*USER_S"},
	} {
		t.Run(test.expression, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIMS CONST USER_S=\"a\"\n#DIMS CONST USER_T=\"b\"\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@USER_F("+test.parameter+"="+test.expression+")\nRETURN\n"), 0o600)
			for _, level := range []string{"light", "full"} {
				result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: level})
				if err != nil {
					t.Fatal(err)
				}
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA176" {
						t.Fatalf("%s rejected valid default: %+v", level, result.Diagnostics)
					}
				}
			}
		})
	}
}

func TestDefaultTypeMismatchStopsLaterEffects(t *testing.T) {
	for _, middle := range []string{"ARG:1=USER_S", "ARG:1=USER_S:0", "ARG:1=\"a\"", "ARGS:0=USER_N", "ARGS:0=USER_N:0", "ARGS:0=1"} {
		t.Run(middle, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIM USER_X\n#DIM USER_Y\n#DIMS CONST USER_S=\"a\"\n#DIM CONST USER_N=1\n"), 0o600)
			source := "@USER_F(ARG:0=GETNUM(ITEMPRICE,\"\",++USER_X)," + middle + ",ARG:2=GETNUM(ITEMPRICE,\"\",++USER_Y))\nRETURN\n" +
				"@USER_PREFIX(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_X-1)))\nRETURN\n@USER_LATER(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_Y-1)))\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			for _, level := range []string{"light", "full"} {
				result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: level})
				if err != nil {
					t.Fatal(err)
				}
				typeErrors, prefixFault := 0, false
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code != "ERA176" {
						continue
					}
					switch diagnostic.Line {
					case 1:
						if strings.Contains(diagnostic.Message, "wrong type") {
							typeErrors++
						}
					case 3:
						prefixFault = strings.Contains(diagnostic.Message, "division or remainder by zero")
					case 5:
						t.Fatalf("%s replayed an unreached default: %+v", level, result.Diagnostics)
					}
				}
				if typeErrors != 1 || !prefixFault {
					t.Fatalf("%s type errors=%d, reached prefix=%v: %+v", level, typeErrors, prefixFault, result.Diagnostics)
				}
			}
		})
	}
}

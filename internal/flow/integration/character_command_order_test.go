package integration

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCharacterRangeFirstFailure(t *testing.T) {
	const setup = "@MAIN\n#DIM USER_Z\n#DIM USER_BOUND\nDELALLCHARA\nADDVOIDCHARA\nUSER_Z=0\n"
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct {
			name, value, command string
			want                 []string
		}{
			{"index before end", "2", "CVARSET CFLAG,1/USER_Z,1,0,USER_BOUND", []string{"ERA146"}},
			{"start before end", "2", "CVARSET CFLAG,0,1,-1,USER_BOUND", []string{"ERA156:argument 4"}},
			{"ordinary target", "2", "CVARSET FLAG,1/USER_Z,1,0,USER_BOUND", []string{"ERA156"}},
			{"rank two target", "2", "CVARSET CDFLAG,1/USER_Z,1,0,USER_BOUND", []string{"ERA156"}},
			{"end reached", "2", "CVARSET CFLAG,0,1,0,USER_BOUND", []string{"ERA156:argument 5"}},
			{"tracked negative", "-1", "CVARSET CFLAG,0,1,USER_BOUND,1", []string{"ERA156:argument 4"}},
			{"converted negative", "2147483648", "CVARSET CFLAG,0,1,0,USER_BOUND", []string{"ERA156:argument 5"}},
			{"converted zero", "-4294967296", "CVARSET CFLAG,0,1,USER_BOUND,1", nil},
			{"index changes bound", "0", "CVARSET CFLAG,++USER_BOUND,1,USER_BOUND,1", []string{"ERA156:argument 4"}},
			{"index restores bound", "1", "CVARSET CFLAG,--USER_BOUND,1,USER_BOUND,1", nil},
			{"random index completes", "2", "CVARSET CFLAG,RAND:2,1,USER_BOUND,1", []string{"ERA156:argument 4"}},
			{"target selector changes bound", "0", "CVARSET CFLAG:(++USER_BOUND):0,0,1,USER_BOUND,1", []string{"ERA156:argument 4"}},
			{"target selector restores bound", "-1", "CVARSET CFLAG:(++USER_BOUND):0,0,1,USER_BOUND,1", nil},
			{"aggregate after division", "2", "PRINTV 1/USER_Z,SUMCARRAY(CFLAG,USER_BOUND,1)", []string{"ERA146"}},
			{"aggregate end before validation", "2", "PRINTV SUMCARRAY(CFLAG,USER_BOUND,1/USER_Z)", []string{"ERA146"}},
			{"aggregate range reached", "2", "PRINTV 1,SUMCARRAY(CFLAG,USER_BOUND,1)", []string{"ERA156:argument 2"}},
			{"aggregate skipped", "2", "PRINTV USER_Z&&SUMCARRAY(CFLAG,USER_BOUND,1)", nil},
			{"aggregate after increment invalid", "0", "PRINTV (++USER_BOUND)+SUMCARRAY(CFLAG,USER_BOUND,1)", []string{"ERA156:argument 2"}},
			{"aggregate after increment valid", "-1", "PRINTV (++USER_BOUND)+SUMCARRAY(CFLAG,USER_BOUND,1)", nil},
			{"aggregate before bit guard", "64", "PRINTV SUMCARRAY(CFLAG,USER_BOUND,1),GETBIT(1,USER_BOUND)", []string{"ERA156:argument 2"}},
			{"aggregate before bit guard in expression", "64", "PRINTV SUMCARRAY(CFLAG,USER_BOUND,1)+GETBIT(1,USER_BOUND)", []string{"ERA156:argument 2"}},
			{"bit guard before aggregate", "64", "PRINTV GETBIT(1,USER_BOUND),SUMCARRAY(CFLAG,USER_BOUND,1)", []string{"ERA178"}},
			{"aggregate before reached division", "0", "PRINTV SUMCARRAY(CFLAG,0,1),1/USER_Z", []string{"ERA146"}},
			{"empty collection with default bound", "0", "DELALLCHARA\nPRINTV SUMCARRAY(CFLAG)", []string{"ERA156"}},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				source := setup + "USER_BOUND=" + tc.value + "\n" + tc.command + "\nRETURN\n"
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
				mustMkdir(t, filepath.Join(root, "CSV"), 0700)
				mustWriteFile(t, filepath.Join(root, "CSV", "VariableSize.csv"), []byte("CFLAG,1000\n"), 0600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				var got []string
				for _, d := range result.Diagnostics {
					if d.Line != 8+strings.Count(tc.command, "\n") {
						continue
					}
					if d.Code == "ERA156" {
						for _, argument := range []string{"argument 2", "argument 4", "argument 5"} {
							if strings.Contains(d.Message, argument) {
								d.Code += ":" + argument
								break
							}
						}
					}
					got = append(got, d.Code)
				}
				if !slices.Equal(got, tc.want) {
					t.Fatalf("got %v, want %v: %+v", got, tc.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestDynamicArrayCopyShape(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct{ name, src, dst, want string }{
			{"types", "NUMBERS", "TEXTS", "types differ"},
			{"ranks", "NUMBERS", "MATRIX", "ranks differ"},
			{"constant", "NUMBERS", "FIXED", "cannot be CONST"},
			{"character", "CFLAG", "NUMBERS", "source cannot be a character variable"},
			{"scalar", "CHARANUM", "NUMBERS", "source must be an array"},
			{"valid", "NUMBERS", "FLAG", ""},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				dir := t.TempDir()
				mustMkdir(t, filepath.Join(dir, "CSV"), 0o755)
				mustWriteFile(t, filepath.Join(dir, "CSV", "VariableSize.csv"), []byte("CFLAG,1000\n"), 0o644)
				mustWriteFile(t, filepath.Join(dir, testGlobalFile), []byte("#DIM NUMBERS,3\n#DIMS TEXTS,3\n#DIM MATRIX,2,3\n#DIM CONST FIXED,3=1,2,3\n"), 0o644)
				code := "@MAIN\n#DIMS USER_SRC\n#DIMS USER_DST\nUSER_SRC '= \"" + tc.src + "\"\nUSER_DST '= \"" + tc.dst + "\"\nARRAYCOPY USER_SRC,USER_DST\nRETURN\n"
				mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(code), 0o644)
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				if tc.want == "" && len(result.Diagnostics) == 0 {
					return
				}
				if tc.want == "" || len(result.Diagnostics) != 1 || result.Diagnostics[0].Code != "ERA156" ||
					!strings.Contains(result.Diagnostics[0].Message, tc.want) {
					t.Fatalf("want %q: %+v", tc.want, result.Diagnostics)
				}
			})
		}
	}
}

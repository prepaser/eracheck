package integration

import (
	"path/filepath"
	"strings"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestExactTryCatchDoesNotHideReachableSource(t *testing.T) {
	for _, test := range []struct {
		name, config, source string
		line                 int
	}{
		{"function", "\ufeff関数・属性については大文字小文字を無視しない:YES\n", "@MAIN\nTRYCCALL foo\nPRINTL success\nCATCH\nPRINTL fallback\nENDCATCH\nRETURN\n@foo\nRETURN\n", 3},
		{"label", "\ufeff大文字小文字の違いを無視する:NO\n", "@MAIN\nTRYCGOTO FOO\nPRINTL live\nCATCH\nPRINTL fallback\nENDCATCH\nRETURN\n$foo\nRETURN\n", 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte(test.config), 0o600)
			mustWriteFile(t, filepath.Join(root, "main.ERB"), []byte(test.source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{World: "closed"})
			if err != nil {
				t.Fatal(err)
			}
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA200" && diagnostic.Line == test.line {
					t.Fatalf("reachable TRY source reported dead: %v", diagnostic)
				}
			}
		})
	}
}

func TestMissingLabelBindingTime(t *testing.T) {
	for _, tc := range []struct {
		command string
		dynamic bool
	}{
		{"TRYCGOTO MISSING", false},
		{"TRYCGOTOFORM MISSING", false},
		{"TRYCGOTOFORM L{0}", false},
		{"TRYCGOTOFORM L{USER_ID}", false},
		{"TRYCGOTOFORM \\@1?FOO#BAR\\@", false},
		{"TRYCGOTOFORM \\@ARG?FOO#BAR\\@", true},
		{"TRYCGOTOFORM PRE\\@ ARG ? FOO # BAR \\@POST", true},
		{"TRYCGOTOFORM %ARGS%", true},
		{"TRYCGOTOFORM L{ARG}", true},
		{"TRYCGOTOFORM L{1 ? 1 # ARG}", true},
		{"TRYCGOTOFORM L{1 ? 1 # ABS(ARG)}", true},
		{"TRYCGOTOFORM L{1 || ABS(ARG)}", true},
		{"TRYCGOTOFORM L{1 || ARG}", true},
		{"TRYCGOTOFORM L{ABS(-1)}", false},
		{`TRYCGOTOFORM \@1?MISSING#{ARG}\@`, true},
		{"TRYCGOTOFORM %USER_S%", true},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(engine+"/"+tc.command, func(t *testing.T) {
				const prefix = "@MAIN(ARG,ARGS)\n#DIM CONST USER_ID=1\n#DIM USER_X\n#DIMS USER_S\nUSER_S '= \"MISSING\"\n"
				source := prefix + tc.command + "\nUSER_X=2\nCATCH\nUSER_X=3\nENDCATCH\nPRINTV 1/(USER_X-2)\nRETURN\n"
				result := analyzeSource(t, source, model.Config{World: "closed", Engine: engine})
				dead := 9
				if tc.dynamic {
					dead = 7
				}
				if result.Warnings != 1 || !hasDiagnostic(result, "ERA200", dead) || hasDiagnostic(result, "ERA146", 11) == tc.dynamic {
					t.Fatalf("%s: %+v", tc.command, result.Diagnostics)
				}
			})
		}
	}
}

func TestFormGotoDeclaredConstants(t *testing.T) {
	for _, command := range []string{
		"GOTOFORM L{USER_ID}", "GOTOFORM L{USER_ID:0}", "TRYGOTOFORM %USER_PREFIX%{USER_ID+0}",
		`GOTOFORM \@USER_ID?L1#OTHER\@`, "GOTOFORM L{ABS(-1)}", "GOTOFORM L{1 || ARG}",
	} {
		source := "@MAIN\n#DIM CONST USER_ID = 1\n#DIMS CONST USER_PREFIX = \"L\"\n#DIM LX\n" + command + "\n$L1\nLX=3\nGOTO DONE\n$OTHER\nLX=2\n$DONE\nPRINTV 1/(LX-3)\nRETURN\n"
		result := analyzeSource(t, source, model.Config{World: "closed"})
		if !hasDiagnostic(result, "ERA146", 12) || !hasDiagnostic(result, "ERA200", 10) {
			t.Errorf("%s: %+v", command, result.Diagnostics)
		}
	}
}

func TestFormGotoConstantScopeAndSize(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "other.erb"), []byte("@OTHER\n#DIM const USER_OTHER = 2\n#DIM const user_item = 1\n#DIM dynamic user_index\nRETURN\n"), 0600)
	mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIM CONST USER_BASE = 1\n"), 0600)
	for _, decl := range []string{"#DIM CONST USER_ID = USER_BASE", "#DIM CONST USER_ID = 1", "#DIM CONST USER_ID,1 = 1", "#DIM const USER_ID,2-1 = 1", "#DIM CONST USER_ID = ABS(-1)"} {
		source := "@MAIN\n" + decl + "\n#DIM LX\nGOTOFORM L{USER_ID}\n$L1\nLX=3\nGOTO DONE\n$OTHER\nLX=2\n$DONE\nPRINTV 1/(LX-3)\nRETURN\n"
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
		result, err := AnalyzeWithOptions(root, model.Config{World: "closed"})
		if err != nil {
			t.Fatal(err)
		}
		if !hasDiagnostic(result, "ERA146", 11) || !hasDiagnostic(result, "ERA200", 9) {
			t.Errorf("%s: %+v", decl, result.Diagnostics)
		}
	}
}

func TestRuntimeFormJumpUsesReachingValue(t *testing.T) {
	const hit = "USER_S '= \"FOO\""
	const miss = "USER_S '= \"FOO \""
	for _, tc := range []struct {
		setup, target string
		canFail       bool
	}{
		{hit, "%USER_S%", false},
		{"USER_S:0 '= \"FOO\"", "%USER_S%", false},
		{"USER_S = FOO", "%USER_S:0%", false},
		{hit + "\n" + miss, "%USER_S%", true},
		{miss + "\nUSER_S:0 '= \"FOO\"", "%USER_S%", false},
		{hit + "\nIF ARG\n" + miss + "\nENDIF", "%USER_S%", true},
		{"IF ARG\n" + hit + "\nELSE\n" + hit + "\nENDIF", "%USER_S%", false},
		{"USER_S:1 '= \"FOO\"", "%USER_S:1%", false},
		{"USER_S:1 '= \"FOO\"", "%USER_S:(2-1)%", false},
		{"USER_S:1 '= \"FOO\"\nUSER_I=1", "%USER_S:USER_I%", false},
		{"USER_S:1 '= \"OTHER\"", "%USER_S:1%", true},
		{"USER_S:0 '= \"FOO\"\nUSER_S:1 '= \"OTHER\"", "%USER_S:1%", true},
	} {
		src := "@MAIN(ARG)\n#DIMS USER_S,2\n#DIM USER_N\n#DIM USER_I\n" + tc.setup + "\nTRYCGOTOFORM " + tc.target + "\nUSER_N=1\nCATCH\nUSER_N=2\nENDCATCH\nPRINTV 1/(USER_N-2)\nRETURN\n$FOO\nRETURN\n"
		result := analyzeSource(t, src, model.Config{World: "closed"})
		if hasDiagnostic(result, "ERA146", 11+strings.Count(tc.setup, "\n")) != tc.canFail {
			t.Errorf("%s with %s: %+v", tc.target, tc.setup, result.Diagnostics)
		}
	}
}

func TestCharacterFormJumpKeepsExplicitSlot(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, setup := range []string{
			"NAME:0 '= \"MISS\"\nNAME '= \"HIT\"",
			"NAME '= \"HIT\"\nNAME:0 '= \"MISS\"",
		} {
			src := "@MAIN\nADDVOIDCHARA\nADDVOIDCHARA\nTARGET=1\n" + setup + "\nTRYGOTOFORM %NAME:0%\nPRINTL reachable\nRETURN\n$HIT\nRETURN\n"
			result := analyzeSource(t, src, model.Config{Engine: engine, World: "closed"})
			if hasDiagnostic(result, "ERA200", 8) {
				t.Fatalf("%s %s: %+v", engine, setup, result.Diagnostics)
			}
		}
		for _, setup := range []string{
			"NAME:0 '= \"HIT\"\nNAME '= \"MISS\"",
			"NAME '= \"MISS\"\nNAME:0 '= \"HIT\"",
		} {
			src := "@MAIN\nADDVOIDCHARA\nADDVOIDCHARA\nTARGET=1\n" + setup + "\nTRYGOTOFORM %NAME:0%\nPRINTL skipped\nRETURN\n$HIT\nRETURN\n"
			result := analyzeSource(t, src, model.Config{Engine: engine, World: "closed"})
			if !hasDiagnostic(result, "ERA200", 8) {
				t.Errorf("%s %s: %+v", engine, setup, result.Diagnostics)
			}
		}
	}
}

func TestFormJumpsUseExactArrayElements(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, command := range []string{"GOTOFORM", "TRYGOTOFORM"} {
			for _, target := range []string{"%USER_S:1%", "%USER_S:(2-1)%", "%USER_S:USER_I%"} {
				src := "@MAIN\n#DIMS USER_S,2\n#DIM USER_I\nUSER_I=1\nUSER_S:0 '= \"MISS\"\nUSER_S:1 '= \"HIT\"\n" + command + " " + target + "\nPRINTL skipped\nRETURN\n$HIT\nRETURN\n"
				result := analyzeSource(t, src, model.Config{Engine: engine, World: "closed"})
				if !hasDiagnostic(result, "ERA200", 8) {
					t.Errorf("%s %s %s: %+v", engine, command, target, result.Diagnostics)
				}
			}
		}
	}
}

func TestFormCallZeroElementAliases(t *testing.T) {
	const prefix = "@MAIN(ARG)\n#DIMS USER_S,2\n#DIM USER_N\n"
	const base = `USER_S '= "MISSING"`
	const zero = `USER_S:0 '= "MISSING"`
	for _, tc := range []struct{ setup, call, want string }{
		{base, "CALLFORM %USER_S:0%", "ERA100"},
		{zero, "JUMPFORM %USER_S%", "ERA100"},
		{"USER_N:0=1", "TRYCALLFORM MISSING_{USER_N}", "ERA202"},
		{`LOCALS:0 '= "MISSING"`, "CALLFORM %LOCALS%", "ERA100"},
		{"IF ARG\n" + base + "\nELSE\n" + zero + "\nENDIF", "CALLFORM %USER_S%", "ERA100"},
		{base + "\nUSER_S:0 '= \"KNOWN\"", "CALLFORM %USER_S%", ""},
		{zero + "\nUSER_S:ARG '= \"KNOWN\"", "CALLFORM %USER_S%", ""},
		{zero, "CALLFORM %USER_S:1%", ""},
	} {
		src := prefix + tc.setup + "\n" + tc.call + "\nRETURN\n@KNOWN\nRETURN\n"
		result := analyzeSource(t, src, model.Config{World: "closed"})
		line := 5 + strings.Count(tc.setup, "\n")
		var got []string
		for _, d := range result.Diagnostics {
			if d.Line == line {
				got = append(got, d.Code)
			}
		}
		if strings.Join(got, ",") != tc.want {
			t.Errorf("%s after %s: got %v, want %q", tc.call, tc.setup, got, tc.want)
		}
	}
}

func TestFormLabelExpansionPreservesLookupKey(t *testing.T) {
	for _, tc := range []struct {
		name, target string
		jumps        bool
	}{
		{"exact", `%"ALT"%`, true},
		{"literal padding", `\s%"ALT"%\t`, true},
		{"trailing value space", `%"ALT "%`, false},
		{"leading value space", `%" ALT"%`, false},
		{"full width literal", `ALT\S`, false},
		{"conditional padding", `\@1? %"ALT "% #OTHER\@`, false},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				source := "@MAIN\n#DIM LX\nTRYCGOTOFORM " + tc.target + "\nLX=2\nCATCH\nLX=1\nENDCATCH\nGOTO DONE\n$ALT\nLX=3\n$DONE\nPRINTV 1/(LX-3)\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed"})
				if hasDiagnostic(result, "ERA200", 4) != tc.jumps || hasDiagnostic(result, "ERA146", 12) != tc.jumps {
					t.Fatalf("%s: %+v", tc.target, result.Diagnostics)
				}
			})
		}
	}
}

func TestConditionalFormLabelRespectsTripleSymbols(t *testing.T) {
	const source = "@MAIN(ARG)\n#DIM LX\nADDVOIDCHARA\nTARGET=0\nNAME:0 '= \"ALT\"\nTRYCGOTOFORM \\@ARG?***#***\\@\nLX=2\nCATCH\nLX=1\nENDCATCH\nGOTO DONE\n$ALT\nLX=3\n$DONE\nPRINTV 1/(LX-1)\nRETURN\n"
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, literal := range []bool{false, true} {
			root := t.TempDir()
			if literal {
				mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("\ufeffFORM中の三連記号を展開しない:YES\n"), 0600)
			}
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed"})
			if err != nil {
				t.Fatal(err)
			}
			if !hasDiagnostic(result, "ERA200", 7) || hasDiagnostic(result, "ERA200", 13) != literal || hasDiagnostic(result, "ERA146", 15) != literal || hasDiagnostic(result, "ERA156", 6) {
				t.Fatalf("engine=%s literal=%v: %+v", engine, literal, result.Diagnostics)
			}
		}
	}
}

func TestFormReferencesUseResolvedTargets(t *testing.T) {
	const source = `@MAIN(ARG)
#DIM CONST USER_ID,1 = 1
#DIMS CONST USER_TEXT,1 = "1"
CALLFORM USER_F_{USER_ID:0}
CALLFORM USER_F_%USER_TEXT:0%
CALLFORM USER_F_{USER_ID:ARG}
CALLFORM USER_F_\@ARG?2#3\@
CALLFORM \@ARG?USER_F_2#USER_F_3\@
CALLFORM USER_F_\@1?1#2\@
CALLFORM MISSING_\@ARG?1#2\@
CALLFORM USER_F_{USER_TEXT}
CALLFORM USER_F_%USER_ID%
GOTOFORM L{USER_ID:(2-2)}
$L2
RETURN
@USER_F_2
RETURN
@USER_F_3
RETURN
`
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		result := analyzeSource(t, source, model.Config{World: "closed", Engine: engine})
		want := map[int]string{4: "ERA100", 5: "ERA100", 9: "ERA100", 10: "ERA204", 11: "ERA159", 12: "ERA159", 13: "ERA101", 15: "ERA200"}
		for _, d := range result.Diagnostics {
			if want[d.Line] != d.Code {
				t.Fatalf("%s: unexpected diagnostic %+v", engine, d)
			}
			delete(want, d.Line)
		}
		if len(want) != 0 {
			t.Fatalf("%s: missing diagnostics %v", engine, want)
		}
	}
}

func TestFormTargetAndControlFlow(t *testing.T) {
	const source = `@MAIN(ARG)
#DIM CONST USER_ID = 1
CALLFORM USER_F_{1 ? USER_ID # ARG}
GOTOFORM L{1 || ARG}
@USER_F_2
RETURN
@BRANCH
#DIM CONST CHOICE = 1
CALLFORM \@CHOICE?STOP#ALIVE\@
PRINTL unreachable
@DYNAMIC(ARG)
CALLFORM \@ARG?STOP#ALIVE\@
PRINTL reachable
@STOP
QUIT
@ALIVE
RETURN
@DRIVER
CALL BRANCH
PRINTL unreachable
@PADDED
TRYCALLFORM %"STOP "%,1
PRINTL reachable
`
	for _, level := range []string{"light", "full"} {
		result := analyzeSource(t, source, model.Config{World: "closed", AnalysisLevel: level})
		if !hasDiagnostic(result, "ERA100", 3) || !hasDiagnostic(result, "ERA101", 4) ||
			hasDiagnostic(result, "ERA200", 10) != (level == "full") || hasDiagnostic(result, "ERA200", 13) ||
			hasDiagnostic(result, "ERA200", 20) != (level == "full") || hasDiagnostic(result, "ERA200", 23) ||
			!hasDiagnostic(result, "ERA202", 22) || hasDiagnostic(result, "ERA139", 22) {
			t.Fatalf("%s: %+v", level, result.Diagnostics)
		}
	}
}

package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestEarlierBuiltinConstructionFailureSuppressesDivision(t *testing.T) {
	for _, test := range []struct {
		name, call string
		invalid    bool
	}{
		{"rgb-out-of-range", `COLOR_FROMRGB(256,0,0)`, true},
		{"rgb-valid", `COLOR_FROMRGB(255,0,0)`, false},
		{"transparent", `COLOR_FROMNAME("Transparent")`, true},
		{"named-color", `COLOR_FROMNAME("Red")`, false},
		{"unicode-position", `ENCODETOUNI("a",1)`, true},
		{"unicode-valid", `ENCODETOUNI("a",0)`, false},
		{"empty-line", `STRLENS(GETLINESTR(""))`, true},
		{"empty-config", `GETCONFIG("")`, true},
		{"empty-config-string", `STRLENS(GETCONFIGS(""))`, true},
	} {
		for _, reverse := range []bool{false, true} {
			for _, level := range []string{"light", "full"} {
				name := test.name + "/" + level
				if reverse {
					name += "/reverse"
				}
				t.Run(name, func(t *testing.T) {
					branch := "(0?" + test.call + "#0)"
					expression := branch + "+1/0"
					if reverse {
						expression = "1/0+" + branch
					}
					root := t.TempDir()
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nPRINTV "+expression+"\nRETURN\n"), 0600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: level, Proofs: true})
					if err != nil {
						t.Fatal(err)
					}
					want := reverse || !test.invalid
					if got := hasDiagnostic(result, "ERA146", 2); got != want {
						t.Fatalf("ERA146=%v, want %v: %+v", got, want, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestTransparentColorUsesOrdinalCase(t *testing.T) {
	for _, test := range []struct {
		name  string
		value string
		want  bool
	}{
		{"transparent", "tRaNsPaReNt", true},
		{"long-s", "Tranſparent", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\nPRINTV COLOR_FROMNAME(\"" + test.value + "\")\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA178", 2); got != test.want {
				t.Fatalf("ERA178=%v, want %v: %+v", got, test.want, result.Diagnostics)
			}
		})
	}
}

func TestNonconstantBuiltinIsNotFoldedDuringConstruction(t *testing.T) {
	for _, level := range []string{"light", "full"} {
		t.Run(level, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_X\nPRINTV (0?COLOR_FROMRGB(256,USER_X,0)#0)+1/0\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: level, Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			if !hasDiagnostic(result, "ERA146", 3) {
				t.Fatalf("a nonconstant unselected method suppressed the real division fault: %+v", result.Diagnostics)
			}
		})
	}
}

func TestArrayConstructionFailureBeforeLiteralDivision(t *testing.T) {
	for _, test := range []struct {
		name, declaration, expression string
		want                          bool
	}{
		{"string excess before", "#DIMS USER_S,1", `1/0+(0?STRLENS(USER_S:0:0)#0)`, false},
		{"string excess after", "#DIMS USER_S,1", `(0?STRLENS(USER_S:0:0)#0)+1/0`, false},
		{"string bound before", "#DIMS USER_S,1", `(0?STRLENS(USER_S:1)#0)+1/0`, false},
		{"string bound after", "#DIMS USER_S,1", `1/0+(0?STRLENS(USER_S:1)#0)`, true},
		{"string in range", "#DIMS USER_S,1", `(0?STRLENS(USER_S:0)#0)+1/0`, true},
		{"rank three missing before", "#DIM USER_B,1,1,1", `1/0+(0?USER_B:0:0#0)`, false},
		{"rank three missing after", "#DIM USER_B,1,1,1", `(0?USER_B:0:0#0)+1/0`, false},
		{"rank three bound before", "#DIM USER_B,1,1,1", `(0?USER_B:0:1:0#0)+1/0`, false},
		{"rank three bound after", "#DIM USER_B,1,1,1", `1/0+(0?USER_B:0:1:0#0)`, true},
		{"rank three in range", "#DIM USER_B,1,1,1", `(0?USER_B:0:0:0#0)+1/0`, true},
		{"empty key before", "#DIM USER_A,1", `(0?USER_A:""#0)+1/0`, false},
		{"empty key after", "#DIM USER_A,1", `1/0+(0?USER_A:""#0)`, true},
		{"reference bound", "#DIM REF USER_R,0", `(0?USER_R:100#0)+1/0`, true},
		{"argument expansion", "#DIM USER_A", `(0?ARG:100#0)+1/0`, true},
	} {
		for _, level := range []string{"light", "full"} {
			t.Run(test.name+"/"+level, func(t *testing.T) {
				root := t.TempDir()
				source := "@MAIN\n" + test.declaration + "\nPRINTV " + test.expression + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: level, Proofs: true})
				if err != nil {
					t.Fatal(err)
				}
				if got := hasDiagnostic(result, "ERA146", 3); got != test.want {
					t.Fatalf("ERA146=%v, want %v: %+v", got, test.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestArrayKeywordBeforeLiteralDivision(t *testing.T) {
	for _, level := range []string{"light", "full"} {
		t.Run(level, func(t *testing.T) {
			root := t.TempDir()
			for _, dir := range []string{"ERB", "CSV"} {
				if err := os.Mkdir(filepath.Join(root, dir), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			mustWriteFile(t, filepath.Join(root, "ERB/vars.ERH"), []byte("#DIM USER_A,1\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, "ERB/USER_A.ERD"), []byte("0,known\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, "CSV/ITEM.csv"), []byte("0,known\n1,123\n"), 0o600)
			cases := []struct {
				expression string
				want       bool
			}{
				{`(0?USER_A:"missing"#0)+1/0`, false},
				{`(0?USER_A:""#0)+1/0`, false},
				{`(0?USER_A:0#0)+1/0`, true},
				{`1/0+(0?USER_A:"missing"#0)`, true},
				{`(0?USER_A:"known"#0)+1/0`, true},
				{`(0?ITEMPRICE:"known"#0)+1/0`, true},
				{`(0?USER_A:("known"*1)#0)+1/0`, true},
				{`(0?USER_A:("missing"*1)#0)+1/0`, false},
				{`(0?USER_A:("kn"+"own")#0)+1/0`, true},
				{`(0?USER_A:("mis"+"sing")#0)+1/0`, false},
				{`1/0+(0?USER_A:("mis"+"sing")#0)`, true},
				{`(0?ITEMPRICE:TOSTR(123)#0)+1/0`, true},
				{`(0?ITEMPRICE:TOSTR(124)#0)+1/0`, false},
				{`1/0+(0?ITEMPRICE:TOSTR(124)#0)`, true},
				{`(0?USER_A:USER_KEY#0)+1/0`, true},
				{`(0?USER_A:USER_KNOWN#0)+1/0`, false},
				{`(0?USER_A:USER_MISSING#0)+1/0`, false},
				{`(0?USER_A:@"{STRLENS("text")}"#0)+1/0`, false},
				{`1/0+(0?USER_A:@"{STRLENS("text")}"#0)`, true},
			}
			source := []string{"@SYSTEM_TITLE", "#DIMS USER_KEY", `#DIMS CONST USER_KNOWN = "known"`, `#DIMS CONST USER_MISSING = "missing"`}
			for _, test := range cases {
				source = append(source, "PRINTV "+test.expression)
			}
			source = append(source, "QUIT", "")
			mustWriteFile(t, filepath.Join(root, "ERB/main.ERB"), []byte(strings.Join(source, "\n")), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: level, Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			for i, test := range cases {
				line := i + 5
				if got := hasDiagnostic(result, "ERA146", line); got != test.want {
					t.Errorf("line %d (%s): ERA146=%v, want %v: %+v", line, test.expression, got, test.want, result.Diagnostics)
				}
			}
		})
	}
}

func TestArraySelectorKeywordBeforeLiteralDivision(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, level := range []string{"light", "full"} {
			t.Run(engine+"/"+level, func(t *testing.T) {
				root := t.TempDir()
				for _, dir := range []string{"ERB", "CSV"} {
					if err := os.Mkdir(filepath.Join(root, dir), 0o700); err != nil {
						t.Fatal(err)
					}
				}
				mustWriteFile(t, filepath.Join(root, "CSV/CDFLAG1.csv"), []byte("0,known\n"), 0o600)
				mustWriteFile(t, filepath.Join(root, "ERB/vars.ERH"), []byte("#DIM USER_A,1,1\n"), 0o600)
				mustWriteFile(t, filepath.Join(root, "ERB/USER_A@1.ERD"), []byte("0,known\n"), 0o600)
				type selectorCase struct {
					expression string
					want       bool
				}
				cases := []selectorCase{
					{`CDFLAG:0:"missing":(1/0)`, false},
					{`CDFLAG:0:"":(1/0)`, false},
					{`CDFLAG:0:("mis"+"sing"):(1/0)`, false},
					{`CDFLAG:0:("known"*1):(1/0)`, true},
					{`CDFLAG:0:"known":(1/0)`, true},
					{`CDFLAG:0:0:(1/0)`, true},
					{`CDFLAG:0:(1/0):"missing"`, true},
					{`CDFLAG:0:USER_KEY:(1/0)`, true},
					{`CDFLAG:0:TOSTR(USER_N):(1/0)`, true},
					{`CDFLAG:0:"missing":(1/1)`, false},
					{`USER_A:100:(1/0)`, true},
				}
				if engine == "emuera-em" {
					cases = append(cases, selectorCase{`USER_A:"missing":(1/0)`, false}, selectorCase{`USER_A:"known":(1/0)`, true})
				}
				source := []string{"@SYSTEM_TITLE", "#DIMS USER_KEY", "#DIM USER_N"}
				for _, test := range cases {
					source = append(source, "PRINTV "+test.expression)
				}
				source = append(source, "QUIT", "")
				mustWriteFile(t, filepath.Join(root, "ERB/main.ERB"), []byte(strings.Join(source, "\n")), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: level, Proofs: true})
				if err != nil {
					t.Fatal(err)
				}
				for i, test := range cases {
					line := i + 4
					if got := hasDiagnostic(result, "ERA146", line); got != test.want {
						t.Errorf("line %d (%s): ERA146=%v, want %v: %+v", line, test.expression, got, test.want, result.Diagnostics)
					}
				}
			})
		}
	}
}

func TestStringRepeatConstructionFailureBeforeDivision(t *testing.T) {
	for _, test := range []struct {
		name, repeat string
		invalid      bool
	}{
		{"negative", "-1", true},
		{"large", "10000", true},
		{"valid", "1", false},
		{"variable", "USER_N", false},
	} {
		for _, reverse := range []bool{false, true} {
			t.Run(test.name+map[bool]string{false: "/before", true: "/after"}[reverse], func(t *testing.T) {
				branch := `(0?STRLENS("x"*` + test.repeat + `)#0)`
				expression := branch + "+1/0"
				if reverse {
					expression = "1/0+" + branch
				}
				root := t.TempDir()
				source := "@MAIN\n#DIM USER_N\nPRINTV " + expression + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Proofs: true})
				if err != nil {
					t.Fatal(err)
				}
				want := reverse || !test.invalid
				if got := hasDiagnostic(result, "ERA146", 3); got != want {
					t.Fatalf("ERA146=%v, want %v: %+v", got, want, result.Diagnostics)
				}
			})
		}
	}
}

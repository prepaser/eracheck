package analyzer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRadixSeparatorsInToInt(t *testing.T) {
	for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
		for _, input := range []string{"0x_1", "0b_1", "0x1_0", "0b1_0", "0x1"} {
			t.Run(engine+"/"+input, func(t *testing.T) {
				root := t.TempDir()
				source := "@MAIN\n#DIM USER_N\nUSER_N = TOINT(\"" + input + "\")\nIF USER_N == 1\nPRINTL body\nENDIF\nPRINTV 1/(USER_N-1)\nRETURN\n"
				if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
					t.Fatal(err)
				}
				result, err := AnalyzeWithOptions(root, Options{Engine: engine, Proofs: true})
				if err != nil {
					t.Fatal(err)
				}
				wantOne := input == "0x1"
				var conditionTrue, conditionFalse, division bool
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA200" && diagnostic.Line == 4 {
						conditionTrue = strings.Contains(diagnostic.Message, "provably true")
						conditionFalse = strings.Contains(diagnostic.Message, "provably false")
					}
					if diagnostic.Code == "ERA146" && diagnostic.Line == 7 {
						division = true
					}
				}
				if division != wantOne || conditionTrue != wantOne || conditionFalse == wantOne {
					t.Fatalf("true=%t false=%t division=%t, want one=%t: %+v", conditionTrue, conditionFalse, division, wantOne, result.Diagnostics)
				}
			})
		}
	}
}

func TestInvalidArrayRangeEvaluatesRemainingPrefix(t *testing.T) {
	for _, test := range []struct {
		name, call string
		want       bool
	}{
		{"start", "FINDELEMENT(USER_A,0,-1,1/USER_X)", true},
		{"end", "FINDELEMENT(USER_A,0,0,-1,1/USER_X)", true},
		{"selector", "FINDELEMENT(USER_A:(1/USER_X),0,-1,1)", true},
		{"match", "MATCH(USER_A,0,-1,1/USER_X)", true},
		{"target", "FINDELEMENT(USER_A,1/USER_X,-1,1)", false},
		{"valid range", "FINDELEMENT(USER_A,0,0,1/USER_X)", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_A,5\n#DIM USER_X\n#DIM USER_N\nUSER_X=0\nUSER_N=" + test.call + "\nRETURN\n"
			if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
			result, err := AnalyzeWithOptions(root, Options{Engine: "emuera-em", Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA146" && diagnostic.Line == 6
			}
			if found != test.want {
				t.Fatalf("division diagnostic = %t, want %t: %+v", found, test.want, result.Diagnostics)
			}
		})
	}
}

func TestCharacterMatchTargetRequiresProvenRange(t *testing.T) {
	for _, test := range []struct {
		name, call string
		want       bool
	}{
		{"target after invalid character range", "CMATCH(USER_A,1/USER_X,1,1)", false},
		{"end before invalid character range", "CMATCH(USER_A,0,-1,1/USER_X)", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "global.erh"), []byte("#DIM CHARADATA USER_A,10\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			source := "@MAIN\n#DIM USER_X\n#DIM USER_N\nDELALLCHARA\nADDVOIDCHARA\nUSER_X=0\nUSER_N=" + test.call + "\nRETURN\n"
			if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
			result, err := AnalyzeWithOptions(root, Options{Engine: "emuera-em", Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA146" && diagnostic.Line == 7
			}
			if found != test.want {
				t.Fatalf("division diagnostic = %t, want %t: %+v", found, test.want, result.Diagnostics)
			}
		})
	}
}

func TestCharacterMatchInvalidRangeDoesNotApplyTargetEffects(t *testing.T) {
	for _, test := range []struct {
		name, bounds string
		condition    bool
		valid        bool
	}{
		{"invalid direct", "1,1", false, false},
		{"invalid after condition", "1,1", true, false},
		{"valid direct", "0,1", false, true},
		{"valid after condition", "0,1", true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			global := "#DIM CHARADATA USER_A,10\n#DIM USER_X\n"
			if err := os.WriteFile(filepath.Join(root, "global.erh"), []byte(global), 0o600); err != nil {
				t.Fatal(err)
			}
			source := "@MAIN\n#DIM USER_N\nDELALLCHARA\nADDVOIDCHARA\nUSER_X=0\nUSER_N=CMATCH(USER_A,MUTATE()," + test.bounds + ")\n"
			line := 7
			if test.condition {
				source += "IF USER_X==1\nPRINTL value\nENDIF\n"
				line += 3
			}
			source += "PRINTV 1/(USER_X-1)\nRETURN\n@MUTATE\n#FUNCTION\nUSER_X=1\nRETURNF 0\n"
			if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
			result, err := AnalyzeWithOptions(root, Options{Engine: "emuera-em", Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			for _, diagnostic := range result.Diagnostics {
				if !test.valid && diagnostic.Code == "ERA146" && diagnostic.Line == line {
					t.Fatalf("invalid range produced a downstream division proof: %+v", result.Diagnostics)
				}
				if test.valid && test.condition && diagnostic.Code == "ERA200" && diagnostic.Line == 7 && strings.Contains(diagnostic.Message, "provably false") {
					t.Fatalf("valid range falsely skipped the target effect: %+v", result.Diagnostics)
				}
			}
		})
	}
}

func TestArraySearchTargetRequiresKnownValidRange(t *testing.T) {
	for _, test := range []struct {
		name, start string
		want        bool
	}{
		{"unknown", "RAND:10", false},
		{"valid", "0", true},
		{"invalid", "6", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_A,5\n#DIM USER_X\n#DIM USER_N\nUSER_X=0\nUSER_N=FINDELEMENT(USER_A,1/USER_X," + test.start + ",5)\nRETURN\n"
			if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
			result, err := AnalyzeWithOptions(root, Options{Engine: "emuera-em", Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA146" && diagnostic.Line == 6
			}
			if found != test.want {
				t.Fatalf("division diagnostic = %t, want %t: %+v", found, test.want, result.Diagnostics)
			}
		})
	}
}

func TestIncrementMutationRequiresWritableSourceDeclaration(t *testing.T) {
	for _, test := range []struct {
		name, declaration, setup string
		line                     int
		constant                 bool
	}{
		{"constant expression initializer", "#DIM CONST USER_C=ABS(0)", "", 3, true},
		{"mutable", "#DIM USER_C=0", "USER_C=0\n", 4, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n" + test.declaration + "\n" + test.setup + "PRINTV 1/(USER_C++)\nRETURN\n"
			if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
			result, err := AnalyzeWithOptions(root, Options{Engine: "emuera-em", Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			var readonly, division bool
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Line == test.line {
					readonly = readonly || diagnostic.Code == "ERA156"
					division = division || diagnostic.Code == "ERA146"
				}
			}
			if readonly != test.constant || division == test.constant {
				t.Fatalf("readonly=%v division=%v constant=%v: %+v", readonly, division, test.constant, result.Diagnostics)
			}
		})
	}
}

package analyzer

import (
	"strings"
	"testing"
)

func TestIgnoredDeclarationDoesNotInvalidateFormConstant(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, late := range []string{"; ignored", "#DIM USER_N", "#DIM CONST USER_N=99", "#DIM OTHER"} {
			source := "@SYSTEM_TITLE\n#DIM CONST USER_N=2\nCALLFORM TARGET_{USER_N}\nPRINTV 1/0\n" + late + "\nRETURN\n@TARGET_2\nQUIT\n"
			result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{Engine: engine, Proofs: true})
			unreachable, zero := false, false
			for _, d := range result.Diagnostics {
				unreachable = unreachable || d.Code == "ERA200" && d.Line == 4
				zero = zero || d.Code == "ERA146" && d.Line == 4
			}
			if !unreachable || zero {
				t.Fatalf("engine=%s late=%q: %+v", engine, late, result.Diagnostics)
			}
			if late != "; ignored" {
				warning := false
				for _, d := range result.Diagnostics {
					warning = warning || d.Code == "ERA042" && d.Line == 5
				}
				if !warning {
					t.Fatalf("engine=%s late=%q: missing ERA042: %+v", engine, late, result.Diagnostics)
				}
			}
			returning := strings.Replace(source, "@TARGET_2\nQUIT", "@TARGET_2\nRETURN", 1)
			result = analyzeFixture(t, map[string]string{facadeTestFile: returning}, Options{Engine: engine, Proofs: true})
			zero = false
			for _, d := range result.Diagnostics {
				zero = zero || d.Code == "ERA146" && d.Line == 4
			}
			if !zero {
				t.Fatalf("engine=%s late=%q: returning target lost error: %+v", engine, late, result.Diagnostics)
			}
		}
	}
}

func TestLiteralDivisionHonorsEarlierReductionFailure(t *testing.T) {
	for _, test := range []struct {
		name, expression string
		zero             bool
	}{
		{"invalid-regex", `STRCOUNT("x","[") + 1/0`, false},
		{"valid-regex", `STRCOUNT("x",".") + 1/0`, true},
		{"valid-class", `STRCOUNT("x","[a-z]+") + 1/0`, true},
		{"division-first", `1/0 + STRCOUNT("x","[")`, true},
		{"invalid-format", `STRLENS(TOSTR(1,"Q")) + 1/0`, false},
		{"valid-format", `STRLENS(TOSTR(1,"D")) + 1/0`, true},
		{"invalid-base", `STRLENS(CONVERT(1,3)) + 1/0`, false},
		{"valid-base", `STRLENS(CONVERT(1,10)) + 1/0`, true},
		{"abs-min", `ABS(-9223372036854775807-1)+1/0`, false},
		{"division-overflow", `((-9223372036854775807-1)/-1)+1/0`, false},
		{"remainder-overflow", `((-9223372036854775807-1)%-1)+1/0`, false},
		{"negative-sqrt", `SQRT(-1)+1/0`, false},
		{"negative-cbrt", `CBRT(-1)+1/0`, false},
		{"zero-log", `LOG(0)+1/0`, false},
		{"power-overflow", `POWER(0,-1)+1/0`, false},
		{"invalid-bit", `GETBIT(0,64)+1/0`, false},
		{"valid-bit", `GETBIT(0,63)+1/0`, true},
		{"invalid-unicode", `STRLENS(UNICODE(65536))+1/0`, false},
		{"valid-unicode", `STRLENS(UNICODE(65))+1/0`, true},
		{"ternary-selected", `(1 ? STRCOUNT("x","[") # 0)+1/0`, false},
		{"ternary-unselected", `(0 ? STRCOUNT("x","[") # 0)+1/0`, false},
		{"ternary-third", `(1 ? 0 # STRCOUNT("x","["))+1/0`, false},
		{"ternary-valid", `(1 ? STRCOUNT("x",".") # 0)+1/0`, true},
		{"ternary-invalid-options", `(0 ? STRCOUNT("x","(?z)") # 0)+1/0`, false},
		{"ternary-valid-lookahead", `(0 ? STRCOUNT("x","(?=x)") # 0)+1/0`, true},
		{"valid-lookahead", `STRCOUNT("x","(?=x)")+1/0`, true},
		{"division-before-fault", `1/0+SQRT(-1)`, true},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(test.name+"/"+engine, func(t *testing.T) {
				result := analyzeFixture(t, map[string]string{facadeTestFile: "@SYSTEM_TITLE\nPRINTV " + test.expression + "\nQUIT\n"}, Options{Engine: engine, Proofs: true})
				got := false
				for _, d := range result.Diagnostics {
					got = got || d.Code == "ERA146"
				}
				if got != test.zero {
					t.Fatalf("ERA146=%v want=%v: %+v", got, test.zero, result.Diagnostics)
				}
			})
		}
	}
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		source := "@SYSTEM_TITLE\n#DIMS USER_S\nPRINTV STRCOUNT(USER_S,\"[\") + 1/0\nQUIT\n"
		result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{Engine: engine, Proofs: true})
		found := false
		for _, d := range result.Diagnostics {
			found = found || d.Code == "ERA146" && d.Line == 3
		}
		if !found {
			t.Fatalf("engine=%s: nonconstant earlier call hid construction fault: %+v", engine, result.Diagnostics)
		}
	}
}

func TestMetadataSelectorUsesRuntimeShortCircuit(t *testing.T) {
	for _, test := range []struct {
		name, selector string
		zero           bool
	}{
		{"skipped-regex", `(0 ? STRCOUNT("x","[") # 0)+1/0`, true},
		{"selected-regex", `(1 ? STRCOUNT("x","[") # 0)+1/0`, false},
		{"skipped-division", `0 ? 1/0 # 0`, false},
		{"selected-division", `1 ? 1/0 # 0`, true},
		{"right-first-zero", `SQRT(-1)/0`, true},
		{"right-first-fault", `(1/0)/SQRT(-1)`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@SYSTEM_TITLE\nPRINTV GETNUM(ITEMPRICE,\"KEY\"," + test.selector + ")\nQUIT\n"
			result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{Engine: "emuera-em", Proofs: true})
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA146"
			}
			if found != test.zero {
				t.Fatalf("ERA146=%v want=%v: %+v", found, test.zero, result.Diagnostics)
			}
		})
	}
}

func TestMetadataRuntimeZeroPrecedesLaterConstructionFailure(t *testing.T) {
	source := "@SYSTEM_TITLE\n#DIM USER_X\nUSER_X=0\nPRINTV GETNUM(ITEMPRICE,\"KEY\",1/USER_X)+STRCOUNT(\"x\",\"[\")\nQUIT\n"
	result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{Engine: "emuera-em", Proofs: true})
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA146" && diagnostic.Line == 4 {
			return
		}
	}
	t.Fatalf("earlier metadata zero division was lost: %+v", result.Diagnostics)
}

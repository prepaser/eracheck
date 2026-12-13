package integration

import (
	"sort"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/analyzer"
	"github.com/prepaser/eracheck/internal/frontend"
	model "github.com/prepaser/eracheck/internal/model"
)

func TestGeneratedBuiltinPrograms(t *testing.T) {
	for _, source := range []string{
		"@MAIN\n#DIM USER_X\n#DIMS USER_S\nUSER_X = ABS(-1)\nUSER_S '= TOSTR(USER_X)\nPRINTV USER_X\n",
		"@MAIN\n#DIM USER_X\nMAP_CREATE \"K\"\nUSER_X = MAP_EXIST(\"K\")\nPRINTV USER_X\n",
		"@MAIN\n#DIM USER_X\nUSER_X = 0\nSETBIT USER_X, 1\nCLEARBIT USER_X, 1\n",
	} {
		result := analyzeSource(t, source, model.Config{})
		if len(result.Diagnostics) != 0 {
			t.Fatalf("valid builtin fixture: %#v", result.Diagnostics)
		}
	}
	invalid := analyzeSource(t, "@MAIN\n#DIM USER_X\nUSER_X = ABS()\n", model.Config{})
	if len(invalid.Diagnostics) != 1 || invalid.Diagnostics[0].Code != "ERA178" {
		t.Fatalf("single-error fixture: %#v", invalid.Diagnostics)
	}
}

func TestGeneratedUnknownProgramsRemainSilent(t *testing.T) {
	result := analyzeSource(t, `@MAIN
#DIM USER_X
#DIM USER_A, 2
#DIMS USER_TARGET
PRINTV 1 / USER_X
PRINTV USER_A:USER_X
PRINTV MAP_EXIST(USER_TARGET)
CALLFORM %USER_TARGET%
`, model.Config{})
	for _, diagnostic := range result.Diagnostics {
		switch diagnostic.Code {
		case "ERA138", "ERA146", "ERA156", "ERA178", "ERA200":
			t.Fatalf("unknown state produced %s: %#v", diagnostic.Code, result.Diagnostics)
		}
	}
}

type normalizedIntegrationDiagnostic struct {
	severity analyzer.Severity
	code     string
	message  string
	proof    string
}

func normalizedIntegrationDiagnostics(diagnostics []analyzer.Diagnostic, replacements map[string]string) []normalizedIntegrationDiagnostic {
	out := make([]normalizedIntegrationDiagnostic, 0, len(diagnostics))
	replace := func(value string) string {
		for from, to := range replacements {
			value = strings.ReplaceAll(value, from, to)
		}
		return value
	}
	for _, diagnostic := range diagnostics {
		proof := ""
		if diagnostic.Proof != nil {
			facts := append([]string(nil), diagnostic.Proof.Facts...)
			for i := range facts {
				facts[i] = replace(facts[i])
			}
			sort.Strings(facts)
			proof = diagnostic.Proof.Kind + "\x00" + strings.Join(facts, "\x00")
		}
		out = append(out, normalizedIntegrationDiagnostic{
			severity: diagnostic.Severity,
			code:     diagnostic.Code,
			message:  replace(diagnostic.Message),
			proof:    proof,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].severity != out[j].severity {
			return out[i].severity < out[j].severity
		}
		if out[i].code != out[j].code {
			return out[i].code < out[j].code
		}
		if out[i].message != out[j].message {
			return out[i].message < out[j].message
		}
		return out[i].proof < out[j].proof
	})
	return out
}

func TestDiagnosticMetamorphicEquivalence(t *testing.T) {
	base := `@HELPER
RETURN
@MAIN
#DIM USER_X
USER_X = 0
CALL HELPER
IF USER_X == 0
PRINTV 1 / USER_X
ENDIF
`
	variants := []struct {
		source       string
		replacements map[string]string
	}{
		{base, nil},
		{`@HELPER
; comment
  RETURN

@MAIN
#DIM USER_X
USER_X=0
CALL HELPER
IF (USER_X == 0)
  PRINTV (1 / USER_X)
ENDIF
`, nil},
		{`@AUX
RETURN
@MAIN
#DIM USER_VALUE
USER_VALUE = 0
CALL AUX
IF USER_VALUE <= 0 && USER_VALUE >= 0
PRINTV 1 / USER_VALUE
ENDIF
`, map[string]string{"AUX": "HELPER", "USER_VALUE": "USER_X"}},
		{`@MAIN
#DIM USER_X
USER_X = 0
CALL HELPER
IF USER_X == 0
PRINTV 1 / USER_X
ENDIF
@HELPER
RETURN
`, nil},
		{`@HELPER
RETURN
@MAIN
#DIM USER_X
USER_X = 0
CALL HELPER
IF !(USER_X != 0)
PRINTV 1 / USER_X
ENDIF
`, nil},
	}
	baseline := analyzeSource(t, variants[0].source, model.Config{Proofs: true})
	assertNoUnexpectedErrors(t, baseline, "ERA146")
	if !hasDiagnostic(baseline, "ERA200", 7) || !hasDiagnostic(baseline, "ERA146", 8) {
		t.Fatalf("metamorphic baseline lacks expected diagnostics: %#v", baseline.Diagnostics)
	}
	want := normalizedIntegrationDiagnostics(baseline.Diagnostics, nil)
	for _, variant := range variants[1:] {
		got := normalizedIntegrationDiagnostics(analyzeSource(t, variant.source, model.Config{Proofs: true}).Diagnostics, variant.replacements)
		if !slicesEqualNormalized(got, want) {
			t.Errorf("diagnostics changed\n got: %#v\nwant: %#v", got, want)
		}
	}
}

func slicesEqualNormalized(left, right []normalizedIntegrationDiagnostic) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func TestEncodingMetamorphicEquivalence(t *testing.T) {
	source := []byte("@MAIN\nPRINTL 日本語\n")
	bom := append([]byte{0xef, 0xbb, 0xbf}, source...)
	cp932 := []byte("@MAIN\nPRINTL \x93\xfa\x96\x7b\x8c\xea\n")
	for _, encoded := range [][]byte{source, bom, cp932} {
		decoded, _, err := frontend.DecodeForEngine(encoded, testEngineEM)
		if err != nil || decoded != string(source) {
			t.Fatalf("source decoding changed text: %q, %v", decoded, err)
		}
	}
	want := normalizedIntegrationDiagnostics(analyzeBytes(t, source, model.Config{}).Diagnostics, nil)
	for _, encoded := range [][]byte{bom, cp932} {
		got := analyzeBytes(t, encoded, model.Config{}).Diagnostics
		filtered := got[:0]
		for _, diagnostic := range got {
			if diagnostic.Code != "ERA002" {
				filtered = append(filtered, diagnostic)
			}
		}
		if normalized := normalizedIntegrationDiagnostics(filtered, nil); !slicesEqualNormalized(normalized, want) {
			t.Errorf("encoding changed diagnostics\n got: %#v\nwant: %#v", normalized, want)
		}
	}
}

func FuzzDiagnosticWhitespaceMetamorphism(f *testing.F) {
	f.Add(uint8(0))
	f.Add(uint8(0xff))
	f.Fuzz(func(t *testing.T, bits uint8) {
		lines := []string{
			"@MAIN", "#DIM USER_X", "USER_X = 0", "IF USER_X == 0", "PRINTV 1 / USER_X", "ENDIF",
		}
		var source strings.Builder
		for i, line := range lines {
			if bits&(1<<uint(i)) != 0 {
				source.WriteString("; generated comment\n")
			}
			if bits&(1<<uint((i+3)%8)) != 0 {
				source.WriteByte(' ')
			}
			source.WriteString(line)
			source.WriteByte('\n')
			if bits&(1<<uint((i+5)%8)) != 0 {
				source.WriteByte('\n')
			}
		}
		want := normalizedIntegrationDiagnostics(analyzeSource(t, strings.Join(lines, "\n")+"\n", model.Config{Proofs: true}).Diagnostics, nil)
		got := normalizedIntegrationDiagnostics(analyzeSource(t, source.String(), model.Config{Proofs: true}).Diagnostics, nil)
		if !slicesEqualNormalized(got, want) {
			t.Fatalf("diagnostics changed\n got: %#v\nwant: %#v", got, want)
		}
	})
}

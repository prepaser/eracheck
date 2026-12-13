package analysis

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestNamedVariableMethodsUseOwningFunction(t *testing.T) {
	other := "@OTHER\n#DIM VALUE,2\nRETURN\n"
	main := "@MAIN\n#DIMS VALUE,4\nSETVAR \"VALUE:3\", \"ok\"\nGETVARS \"VALUE\"\nRETURN\n"
	for _, files := range []map[string]string{
		{"main.erb": other + main},
		{"main.erb": main + other},
		{"other.erb": other, "main.erb": main},
	} {
		result := analyzeFormalBindingFiles(t, files, "emuera-em")
		if got := arrayContractDiagnostics(result); len(got) != 0 {
			t.Fatalf("valid private references rejected: %#v", got)
		}
	}
	result := analyzeFormalBindingFiles(t, map[string]string{
		"main.erb": "@OTHER\n#DIMS VALUE,4\nRETURN\n@MAIN\n#DIM VALUE,2\nSETVAR \"VALUE:3\", 1\nGETVARS \"VALUE\"\nRETURN\n",
	}, "emuera-em")
	if got := arrayContractDiagnostics(result); len(got) != 2 {
		t.Fatalf("invalid private references not rejected: %#v", got)
	}
}

func TestArrayOnlyContractsRejectSystemScalars(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			result := analyzeFormalBindingFiles(t, map[string]string{
				"main.erb": `@MAIN
#DIM N
VARSIZE CHARANUM
N = VARSIZE("CHARANUM")
N = SUMARRAY(CHARANUM)
N = MAXARRAY(CHARANUM)
N = MATCH(CHARANUM, 0)
N = ARRAYMSORT(CHARANUM, RESULT)
RETURN
`,
			}, engine)
			if got := arrayContractDiagnostics(result); len(got) != 6 {
				t.Fatalf("scalar array diagnostics = %#v, want six", got)
			}
		})
	}
}

func TestArrayOnlyContractsRejectSystemArrayTypeMismatches(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			result := analyzeFormalBindingFiles(t, map[string]string{
				"main.erb": `@MAIN
#DIM N
N = SUMARRAY(ABLNAME)
N = MAXARRAY(ABLNAME)
N = SUMCARRAY(RESULT)
N = SUMCARRAY(CSTR)
N = SUMARRAY(RAND)
N = ARRAYMSORT(RAND, RESULT)
N = VARSIZE("RAND")
RETURN
`,
			}, engine)
			if got := arrayContractDiagnostics(result); len(got) != 7 {
				t.Fatalf("system array diagnostics = %#v, want seven", got)
			}
		})
	}
}

func TestArrayOnlyContractsKeepImplicitUserArrays(t *testing.T) {
	result := analyzeFormalBindingFiles(t, map[string]string{
		"main.erb": `@MAIN
#DIM N
#DIM USER_VALUE
#DIM CONST USER_CONST = 1
VARSIZE USER_VALUE
N = VARSIZE("USER_VALUE")
N = SUMARRAY(USER_VALUE)
N = MAXARRAY(USER_VALUE)
N = MATCH(USER_VALUE, 0)
N = ARRAYMSORT(USER_VALUE, RESULT)
N = MAXARRAY(USER_CONST)
RETURN
`,
	}, "emuera-em")
	if got := arrayContractDiagnostics(result); len(got) != 0 {
		t.Fatalf("valid arrays rejected: %#v", got)
	}
}

func TestArrayOnlyContractsKeepValidSystemArrays(t *testing.T) {
	result := analyzeFormalBindingFiles(t, map[string]string{
		"main.erb": `@MAIN
#DIM N
N = SUMARRAY(RESULT)
N = MAXARRAY(ITEMPRICE)
N = SUMCARRAY(ABL)
N = ARRAYMSORT(RESULT, RESULT)
N = ARRAYMSORTEX(RESULT, RESULTS)
N = VARSIZE("ABLNAME")
RETURN
`,
	}, "emuera-em")
	if got := arrayContractDiagnostics(result); len(got) != 0 {
		t.Fatalf("valid system arrays rejected: %#v", got)
	}
}

func arrayContractDiagnostics(result model.SemanticResult) []model.DiagnosticCandidate {
	var got []model.DiagnosticCandidate
	for _, check := range result.RuntimeChecks {
		result.Candidates = append(result.Candidates, check.Candidate)
	}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA156" || candidate.Code == "ERA178" {
			got = append(got, candidate)
		}
	}
	return got
}

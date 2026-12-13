package integration

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	flowproof "github.com/prepaser/eracheck/internal/flow/internal/proof"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
)

type RuleStatus = contracts.RuleStatus
type RuleSpec = contracts.RuleSpec
type Severity = flowreport.Severity

const (
	Production  = contracts.Production
	Quarantined = contracts.Quarantined
)

func Rule(code string) (contracts.RuleSpec, bool) { return contracts.Rule(code) }

func Rules() []contracts.RuleSpec { return contracts.Rules() }

func RuleTableMarkdown(severity flowreport.Severity) string {
	return contracts.RuleTableMarkdown(severity)
}

func sortDiagnostics(diagnostics []flowreport.Diagnostic) {
	flowproof.SortDiagnostics(diagnostics)
}

func TestRuleRegistry(t *testing.T) {
	rules := Rules()
	for i, rule := range rules {
		checkRuleRegistryEntry(t, rules, i, rule)
	}

	codePattern := regexp.MustCompile(`"ERA[0-9]{3}"`)
	err := filepath.WalkDir("..", func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if entry.Name() == "integration" || entry.Name() == "testdata" || entry.Name() == "testsupport" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		checkRegisteredRuleUses(t, path, codePattern.FindAll(source, -1))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func checkRuleRegistryEntry(t *testing.T, rules []RuleSpec, index int, rule RuleSpec) {
	t.Helper()
	if index > 0 && rules[index-1].Code >= rule.Code {
		t.Fatalf("rules are not sorted: %s, %s", rules[index-1].Code, rule.Code)
	}
	if rule.Code == "" || rule.Title == "" || rule.Description == "" || rule.Reference == "" {
		t.Fatalf("incomplete rule: %+v", rule)
	}
	switch rule.Status {
	case Production, Quarantined:
	default:
		t.Fatalf("invalid rule status: %+v", rule)
	}
}

func checkRegisteredRuleUses(t *testing.T, path string, matches [][]byte) {
	t.Helper()
	for _, match := range matches {
		code := strings.Trim(string(match), `"`)
		if _, ok := Rule(code); !ok {
			t.Errorf("%s uses unregistered rule %s", path, code)
		}
	}
}

func TestCheckRuleTablesMatchRegistry(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "checks.md"))
	if err != nil {
		t.Fatal(err)
	}
	assertGeneratedRuleTables(t, string(source))
}

func assertGeneratedRuleTables(t *testing.T, source string) {
	t.Helper()
	for _, severity := range []Severity{Error, Warn, Info} {
		start := "<!-- BEGIN GENERATED " + strings.ToUpper(string(severity)) + " RULES -->"
		end := "<!-- END GENERATED " + strings.ToUpper(string(severity)) + " RULES -->"
		i, j := strings.Index(source, start), strings.Index(source, end)
		if i < 0 || j < i {
			t.Fatalf("checks document lacks generated %s rule markers", severity)
		}
		got := strings.TrimSpace(source[i+len(start) : j])
		want := strings.TrimSpace(RuleTableMarkdown(severity))
		if got != want {
			t.Errorf("checks document %s rule table is stale; run go generate ./internal/analyzer", severity)
		}
	}
}

func TestSortDiagnosticsBreaksEveryTie(t *testing.T) {
	diagnostics := []Diagnostic{
		{File: testMainFile, Line: 1, Column: 1, Severity: Warn, Code: "ERA133", Message: "z"},
		{File: testMainFile, Line: 1, Column: 1, Severity: Warn, Code: "ERA133", Message: "a"},
	}
	sortDiagnostics(diagnostics)
	if diagnostics[0].Message != "a" || diagnostics[1].Message != "z" {
		t.Fatalf("%+v", diagnostics)
	}
}

func TestKnownColorNames(t *testing.T) {
	if len(knownColorNames) != 174 || !knownColorNames["ALICEBLUE"] ||
		!knownColorNames["ACTIVEBORDER"] || !knownColorNames["MENUHIGHLIGHT"] ||
		!knownColorNames["REBECCAPURPLE"] ||
		knownColorNames["TRANSPARENT"] {
		t.Fatalf("unexpected System.Drawing color set: %d names", len(knownColorNames))
	}
}

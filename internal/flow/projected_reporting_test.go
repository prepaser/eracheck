package flow

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/semantic"
)

func TestProjectedReportingMatchesFullAnalysis(t *testing.T) {
	for _, tc := range []struct {
		name, selected, other string
		fallback              bool
	}{
		{"independent", "@MAIN\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n", "@OTHER\n#DIM USER_Y\nUSER_Y=0\nSKIPDISP 0\nPRINTV 1/USER_Y\nRETURN\n", false},
		{"conditional", "@MAIN\n#DIM USER_Z\nUSER_Z=0\nIF USER_Z==0\nPRINTL hit\nELSE\nPRINTL dead\nENDIF\nRETURN\n", "@OTHER\nRETURN\n", false},
		{"case and mutation", "@MAIN\n#DIM USER_Z\nUSER_Z=0\nSELECTCASE USER_Z\nCASE 0\nUSER_Z++\nCASEELSE\nUSER_Z=0\nENDSELECT\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n", "@OTHER\nRETURN\n", false},
		{"expression return", "@MAIN\n#FUNCTION\n#DIM USER_Z\nUSER_Z=0\nRETURNF 1/USER_Z\n", "@OTHER\nRETURN\n", false},
		{"dead event call", "@WORK\nCALLEVENT EVENT_TEST\nRETURN\n", "@EVENT_TEST\nRETURN\nCALL WORK\n", true},
		{"dead recursive edge", "@MAIN\nCALL OTHER\nRETURN\n", "@OTHER\nRETURN\nCALL MAIN\n", true},
		{"global call", "@MAIN\n#DIM USER_Z\nUSER_Z=0\nCALL HELPER\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n", "@HELPER\nPRINTL ok\nRETURN\nPRINTV 1/0\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			selected := filepath.Join(root, "a.erb")
			for path, source := range map[string]string{selected: tc.selected, filepath.Join(root, "b.erb"): tc.other} {
				if err := os.WriteFile(path, []byte(source), 0600); err != nil {
					t.Fatal(err)
				}
			}
			config, err := frontend.ResolveConfig(root, Options{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: config.Engine, TypedOperands: contracts.TypedOperandCommands(), FlowTypedOperands: contracts.FlowTypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies()})
			if err != nil {
				t.Fatal(err)
			}
			analyze := func(paths map[string]map[int]bool) (Result, AnalysisAudit) {
				sem := semantic.Analyze(loaded.Project, config)
				result, audit, err := AnalyzeProjectedProjectAuditsWithTiming(root, loaded.Project, &sem, config, nil, paths)
				if err != nil {
					t.Fatal(err)
				}
				return result, audit
			}
			full, fullAudit := analyze(nil)
			partial, partialAudit := analyze(map[string]map[int]bool{selected: nil})
			var fullDiags, partialDiags []Diagnostic
			for _, d := range full.Diagnostics {
				if d.File == selected {
					fullDiags = append(fullDiags, d)
				}
			}
			for _, d := range partial.Diagnostics {
				if d.File == selected {
					partialDiags = append(partialDiags, d)
				}
			}
			if !reflect.DeepEqual(fullDiags, partialDiags) {
				t.Fatalf("diagnostics full=%+v partial=%+v", fullDiags, partialDiags)
			}
			filterOutcomes := func(audit AnalysisAudit) []ProofOutcomeAuditRecord {
				var records []ProofOutcomeAuditRecord
				for _, row := range audit.ProofOutcomes {
					if row.File == selected {
						row.CandidateID = 0
						records = append(records, row)
					}
				}
				return records
			}
			if a, b := filterOutcomes(fullAudit), filterOutcomes(partialAudit); !reflect.DeepEqual(a, b) {
				t.Fatalf("outcomes full=%+v partial=%+v", a, b)
			}
			filterAudit := func(audit AnalysisAudit) AnalysisAudit {
				var filtered AnalysisAudit
				for _, row := range audit.ERA200 {
					if row.File == selected {
						filtered.ERA200 = append(filtered.ERA200, row)
					}
				}
				for _, row := range audit.Selectors {
					if row.File == selected {
						filtered.Selectors = append(filtered.Selectors, row)
					}
				}
				for _, row := range audit.Suppressions {
					if row.File == selected {
						filtered.Suppressions = append(filtered.Suppressions, row)
					}
				}
				for _, row := range audit.LineageSuppressions {
					if row.File == selected {
						filtered.LineageSuppressions = append(filtered.LineageSuppressions, row)
					}
				}
				return filtered
			}
			if a, b := filterAudit(fullAudit), filterAudit(partialAudit); !reflect.DeepEqual(a, b) {
				t.Fatalf("audit full=%+v partial=%+v", a, b)
			}
			for _, row := range partialAudit.ProofOutcomeSummary {
				if !row.Reconciled || !row.SemanticReconciled {
					t.Fatalf("inconsistent summary: %+v", row)
				}
			}
			metric := func(result Result) uint64 {
				for _, m := range AnalysisMetrics(result) {
					if m.Name == "cfg-functions/op" {
						return m.Value
					}
				}
				return 0
			}
			if a, b := metric(full), metric(partial); a == 0 || (!tc.fallback && b >= a) || (tc.fallback && b != a) {
				t.Fatalf("CFG full=%d partial=%d fallback=%t", a, b, tc.fallback)
			}
		})
	}
}

func TestProjectedReportingSelectsFunctionHeader(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "main.erb")
	source := "@FIRST\n#DIM USER_X\nUSER_X=0\nSKIPDISP 0\nPRINTV 1/USER_X\nRETURN\n@SECOND\n#DIM USER_Y\nUSER_Y=0\nSKIPDISP 0\nPRINTV 1/USER_Y\nRETURN\n"
	if err := os.WriteFile(path, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	config, err := frontend.ResolveConfig(root, Options{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: config.Engine, TypedOperands: contracts.TypedOperandCommands(), FlowTypedOperands: contracts.FlowTypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies()})
	if err != nil {
		t.Fatal(err)
	}
	run := func(functions map[string]map[int]bool) (Result, AnalysisAudit) {
		sem := semantic.Analyze(loaded.Project, config)
		r, a, err := AnalyzeProjectedProjectAuditsWithTiming(root, loaded.Project, &sem, config, nil, functions)
		if err != nil {
			t.Fatal(err)
		}
		return r, a
	}
	full, fullAudit := run(nil)
	for _, tc := range []struct{ header, end int }{{1, 6}, {7, 12}} {
		partial, partialAudit := run(map[string]map[int]bool{path: {tc.header: true}})
		filter := func(r Result) []Diagnostic {
			var rows []Diagnostic
			for _, row := range r.Diagnostics {
				if row.File == path && row.Line >= tc.header && row.Line <= tc.end {
					rows = append(rows, row)
				}
			}
			return rows
		}
		if a, b := filter(full), filter(partial); len(a) == 0 || !reflect.DeepEqual(a, b) {
			t.Fatalf("header %d diagnostics full=%+v partial=%+v", tc.header, a, b)
		}
		filterOutcomes := func(a AnalysisAudit) []ProofOutcomeAuditRecord {
			var rows []ProofOutcomeAuditRecord
			for _, row := range a.ProofOutcomes {
				if row.File == path && row.Line >= tc.header && row.Line <= tc.end {
					row.CandidateID = 0
					rows = append(rows, row)
				}
			}
			return rows
		}
		if a, b := filterOutcomes(fullAudit), filterOutcomes(partialAudit); !reflect.DeepEqual(a, b) {
			t.Fatalf("header %d outcomes full=%+v partial=%+v", tc.header, a, b)
		}
		var fullFunctions, partialFunctions, fullSummaries, partialSummaries uint64
		for _, m := range AnalysisMetrics(full) {
			if m.Name == "cfg-functions/op" {
				fullFunctions = m.Value
			}
			if m.Name == "summary-functions/op" {
				fullSummaries = m.Value
			}
		}
		for _, m := range AnalysisMetrics(partial) {
			if m.Name == "cfg-functions/op" {
				partialFunctions = m.Value
			}
			if m.Name == "summary-functions/op" {
				partialSummaries = m.Value
			}
		}
		if fullFunctions == 0 || partialFunctions >= fullFunctions {
			t.Fatalf("header %d full=%d partial=%d", tc.header, fullFunctions, partialFunctions)
		}
		if fullSummaries == 0 || partialSummaries != 0 {
			t.Fatalf("header %d full summaries=%d partial=%d", tc.header, fullSummaries, partialSummaries)
		}
	}
}

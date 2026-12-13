package analysis

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func TestNameTableBoundsReportEachInvalidRow(t *testing.T) {
	table := model.NameTable{
		Rows: []model.NameTableRow{{Index: 0, Line: 1, Source: "CSV/Table.ERD"}, {Index: 2, Line: 2, Source: "CSV/Table.ERD"}, {Index: 1, Line: 3, Source: "CSV/Table.ERD"}, {Index: -1, Line: 4, Source: "CSV/Table.ERD"}},
		Sources: []model.NameTableSource{{
			Identity: "CSV/Table.ERD",
			Source:   "0,OK\n2,TOO_LARGE\n1,ALSO_OK\n-1,NEGATIVE\n",
		}},
	}
	_, candidates := bindNameTable(table, "TABLE", 2)
	if len(candidates) != 2 {
		t.Fatalf("candidates = %#v", candidates)
	}
	if candidates[0].At.Line != 2 || candidates[1].At.Line != 4 {
		t.Fatalf("candidate locations = %#v", candidates)
	}
	for _, candidate := range candidates {
		if candidate.Code != "ERA158" || candidate.At.File != "CSV/Table.ERD" {
			t.Fatalf("candidate = %#v", candidate)
		}
	}
}

func TestNameTableBoundsIgnoreRuntimeRejectedNBSPIndex(t *testing.T) {
	table := model.NameTable{
		Rows: []model.NameTableRow{{Index: 2, Line: 2, Source: "CSV/Table.ERD"}},
		Sources: []model.NameTableSource{{
			Identity: "CSV/Table.ERD",
			Source:   "\u00a02,REJECTED\n2,TOO_LARGE\n",
		}},
	}
	_, candidates := bindNameTable(table, "TABLE", 2)
	if len(candidates) != 1 || candidates[0].At.Line != 2 {
		t.Fatalf("candidates = %#v", candidates)
	}
}

func TestNameTableBoundsRespectFullSpacePolicy(t *testing.T) {
	for _, test := range []struct {
		name      string
		fullSpace model.TriState
		want      int
	}{
		{name: "enabled", fullSpace: model.TriEnabled, want: 1},
		{name: "disabled", fullSpace: model.TriDisabled, want: 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			table := model.NameTable{FullSpace: test.fullSpace, Sources: []model.NameTableSource{{
				Identity: "CSV/Table.ERD", Source: "　2,TOO_LARGE\n",
			}}}
			if test.fullSpace == model.TriEnabled {
				table.Rows = []model.NameTableRow{{Index: 2, Line: 1, Source: "CSV/Table.ERD"}}
			}
			_, candidates := bindNameTable(table, "TABLE", 2)
			if len(candidates) != test.want {
				t.Fatalf("candidates = %#v", candidates)
			}
		})
	}
}

func TestNameTableBoundsUseLogicalContinuationRows(t *testing.T) {
	table := model.NameTable{
		FullSpace: model.TriEnabled, ContinuationReplacement: " ", ContinuationReplacementKnown: true,
		Sources: []model.NameTableSource{{
			Identity: "ERB/TABLE.ERD",
			Source:   "{\n0,KEY,\n3,LATE\n}\n",
		}},
		Rows: []model.NameTableRow{{Index: 0, Line: 2, Source: "ERB/TABLE.ERD"}},
	}
	_, candidates := bindNameTable(table, "TABLE", 2)
	if len(candidates) != 0 {
		t.Fatalf("physical continuation fields produced bounds diagnostics = %#v", candidates)
	}
}

func TestBoundNameTableDropsOutOfRangeRowsBeforeReverseChecks(t *testing.T) {
	duplicate := model.DiagnosticCandidate{
		At: model.Location{File: "ERB/TABLE.ERD", Line: 2, Column: 1}, Code: "ERA160",
		Message: `duplicate name "DUP" maps to both -1 and 1`,
	}
	table := model.NameTable{
		Variable: "TABLE", Ambiguous: true,
		Rows: []model.NameTableRow{
			{Index: -1, Name: "DUP", Line: 1, Source: "ERB/TABLE.ERD"},
			{Index: 1, Name: "DUP", Line: 2, Source: "ERB/TABLE.ERD"},
		},
		Sources:             []model.NameTableSource{{Identity: "ERB/TABLE.ERD"}},
		Candidates:          []model.DiagnosticCandidate{duplicate},
		DuplicateCandidates: []model.DiagnosticCandidate{duplicate},
	}
	bound, candidates := bindNameTable(table, "TABLE", 2)
	if bound.Ambiguous {
		t.Fatalf("out-of-range row made table ambiguous: %#v", bound)
	}
	if index, ok := bound.Lookup("DUP"); !ok || index != 1 {
		t.Fatalf("in-range alias = %d, %v; table=%#v", index, ok, bound)
	}
	if _, ok := bound.Name(-1); ok {
		t.Fatalf("out-of-range index remained in reverse table: %#v", bound.Indices)
	}
	if len(candidates) != 1 || candidates[0].Code != "ERA158" || candidates[0].At.Line != 1 {
		t.Fatalf("bounds candidates = %#v", candidates)
	}
}

func TestBoundNameTablePreservesSourceAmbiguity(t *testing.T) {
	table := model.NameTable{
		Variable: "TABLE", Ambiguous: true, SourceAmbiguous: true,
		Rows: []model.NameTableRow{{Index: 0, Name: "FIRST", Line: 1, Source: "ERB/TABLE.ERD"}},
	}
	bound, _ := bindNameTable(table, "TABLE", 1)
	if !bound.Ambiguous || !bound.SourceAmbiguous {
		t.Fatalf("source ambiguity was cleared: %#v", bound)
	}
}

func TestBoundNameTableKeepsMalformedERA160(t *testing.T) {
	table := model.NameTable{Candidates: []model.DiagnosticCandidate{{
		At: model.Location{File: "ERB/TABLE.ERD", Line: 1}, Code: "ERA160", Message: "name table index is not an integer",
	}}}
	bound, candidates := bindNameTable(table, "TABLE", 1)
	if len(candidates) != 1 || len(bound.Candidates) != 1 || candidates[0].Message != "name table index is not an integer" {
		t.Fatalf("malformed ERA160 was discarded: bound=%#v candidates=%#v", bound, candidates)
	}
}

func TestBoundNameTableKeepsSameSourceDuplicateIndexWarning(t *testing.T) {
	candidate := model.DiagnosticCandidate{
		At: model.Location{File: "ERB/TABLE.ERD", Line: 2, Column: 1}, Code: "ERA160",
		Message: "duplicate name table index 1 replaces the previous value",
	}
	table := model.NameTable{
		Rows: []model.NameTableRow{
			{Index: 1, Name: "FIRST", Line: 1, Source: "ERB/TABLE.ERD"},
			{Index: 1, Name: "SECOND", Line: 2, Source: "ERB/TABLE.ERD"},
		},
		Candidates:               []model.DiagnosticCandidate{candidate},
		DuplicateCandidates:      []model.DiagnosticCandidate{candidate},
		DuplicateIndexCandidates: []model.DiagnosticCandidate{candidate},
	}
	bound, candidates := bindNameTable(table, "TABLE", 2)
	if bound.Indices[1] != "SECOND" || len(candidates) != 1 || candidates[0] != candidate {
		t.Fatalf("same-source duplicate index = table=%#v candidates=%#v", bound, candidates)
	}
}

func TestCheckNameTablesBindsRowsToDeclaredDimension(t *testing.T) {
	loader := model.LoaderFacts{ERDNameTables: model.NameTables{Tables: map[model.NameTableKey]model.NameTable{
		{Variable: "TABLE", Dimension: 1}: {
			Variable: "TABLE", Dimension: 1,
			Rows: []model.NameTableRow{
				{Index: 1, Name: "DUP", Line: 1, Source: "ERB/TABLE.ERD"},
				{Index: 2, Name: "DUP", Line: 2, Source: "ERB/TABLE.ERD"},
			},
		},
	}}}
	analyzer := projectAnalyzer{
		loader: loader,
		names:  symbols.NewPolicy(model.RuntimeSettings{IgnoreCase: model.TriDisabled}),
		result: model.SemanticResult{Globals: []model.GlobalSymbol{{Name: "TABLE", Dimensions: []int{2}, Count: 1}}},
	}
	analyzer.symbols = testSymbolIndex(analyzer.names, nil, analyzer.result.Globals)
	analyzer.checkNameTables()
	table := analyzer.loader.ERDNameTables.Tables[model.NameTableKey{Variable: "TABLE", Dimension: 1}]
	if table.Ambiguous || table.Names["DUP"] != 1 || len(table.Candidates) != 1 || table.Candidates[0].Code != "ERA158" {
		t.Fatalf("bound semantic table = %#v candidates=%#v", table, analyzer.result.Candidates)
	}
	if len(analyzer.result.Candidates) != 1 || analyzer.result.Candidates[0].Code != "ERA158" {
		t.Fatalf("bound semantic candidates = %#v", analyzer.result.Candidates)
	}
}

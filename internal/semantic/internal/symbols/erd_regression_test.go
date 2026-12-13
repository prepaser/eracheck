package symbols

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestResolveERDNameBindsTypedRankedArray(t *testing.T) {
	tables := model.NameTables{Tables: map[model.NameTableKey]model.NameTable{
		{Variable: "TABLE", Dimension: 1, Explicit: true}: {Variable: "TABLE", Dimension: 1, Explicit: true, Size: 2, Indices: map[int]string{1: "ONE"}},
	}}
	name, ok := ResolveERDName(tables, "TABLE", model.ValueDeclaration{Dimensions: []int{2, 2}}, 1, 1)
	if !ok || name != "ONE" {
		t.Fatalf("ERD lookup = %q, %v", name, ok)
	}
}

func TestResolveERDNameKeepsWrongRankAndBoundsUnknown(t *testing.T) {
	tables := model.NameTables{Tables: map[model.NameTableKey]model.NameTable{
		{Variable: "TABLE", Dimension: 1}: {Variable: "TABLE", Dimension: 1, Size: 3, Indices: map[int]string{2: "TWO"}},
	}}
	if name, ok := ResolveERDName(tables, "TABLE", model.ValueDeclaration{Dimensions: []int{2, 2}}, 1, 3); ok || name != "" {
		t.Fatalf("wrong-rank ERD lookup = %q, %v", name, ok)
	}
	if name, ok := ResolveERDName(tables, "TABLE", model.ValueDeclaration{Dimensions: []int{2}}, 2, 1); ok || name != "" {
		t.Fatalf("out-of-bounds ERD lookup = %q, %v", name, ok)
	}
}

func TestResolveERDNameKeepsUnsuffixedAndExplicitOneDistinct(t *testing.T) {
	tables := model.NameTables{Tables: map[model.NameTableKey]model.NameTable{
		{Variable: "TABLE", Dimension: 1}:                 {Variable: "TABLE", Dimension: 1, Indices: map[int]string{0: "PLAIN"}},
		{Variable: "TABLE", Dimension: 1, Explicit: true}: {Variable: "TABLE", Dimension: 1, Explicit: true, Indices: map[int]string{0: "ATONE"}},
	}}
	decl := model.ValueDeclaration{Dimensions: []int{1}}
	if name, ok := ResolveERDNameDefault(tables, "TABLE", decl, 0); !ok || name != "PLAIN" {
		t.Fatalf("unsuffixed ERD lookup = %q, %v", name, ok)
	}
	if name, ok := ResolveERDNameDefault(tables, "TABLE", model.ValueDeclaration{Dimensions: []int{1, 1}}, 0); ok || name != "" {
		t.Fatalf("rank-two unsuffixed ERD lookup = %q, %v", name, ok)
	}
	if name, ok := ResolveERDName(tables, "TABLE", model.ValueDeclaration{Dimensions: []int{1, 1}}, 0, 1); !ok || name != "ATONE" {
		t.Fatalf("explicit @1 ERD lookup = %q, %v", name, ok)
	}
	if name, ok := ResolveERDName(tables, "TABLE", decl, 0, 0); ok || name != "" {
		t.Fatalf("explicit @0 ERD lookup = %q, %v", name, ok)
	}
	if name, ok := ResolveERDName(tables, "TABLE", model.ValueDeclaration{Dimensions: []int{1}}, 0, 1); ok || name != "" {
		t.Fatalf("rank-one explicit @1 ERD lookup = %q, %v", name, ok)
	}
}

func TestResolveERDIndexBindsAliasToDeclaration(t *testing.T) {
	tables := model.NameTables{Tables: map[model.NameTableKey]model.NameTable{
		{Variable: "TABLE", Dimension: 1, Explicit: true}: {Variable: "TABLE", Dimension: 1, Explicit: true, Size: 3, Names: map[string]int{"KEY": 2}},
	}}
	if index, ok := ResolveERDIndex(tables, "TABLE", model.ValueDeclaration{Dimensions: []int{3, 3}}, "KEY", 1); !ok || index != 2 {
		t.Fatalf("ERD alias lookup = %d, %v", index, ok)
	}
	if index, ok := ResolveERDIndex(tables, "TABLE", model.ValueDeclaration{Dimensions: []int{2}}, "KEY", 1); ok || index != 0 {
		t.Fatalf("out-of-bounds ERD alias lookup = %d, %v", index, ok)
	}
}

func TestBindNameTableKeepsCommonDecodedEntries(t *testing.T) {
	table := model.NameTable{
		CommonDecoded: true, SourceAmbiguous: true,
		Names: map[string]int{"KNOWN": 1, "OUT": 4}, Indices: map[int]string{1: "KNOWN", 4: "OUT"},
		Rows:       []model.NameTableRow{{Source: "TABLE.ERD", Line: 1, Index: 1, Name: "KNOWN"}, {Source: "TABLE.ERD", Line: 2, Index: 4, Name: "OUT"}},
		Candidates: []model.DiagnosticCandidate{{At: model.Location{File: "TABLE.ERD", Line: 3, Column: 1}, Code: "ERA158", Message: "bad row"}},
	}
	bound, diagnostics := BindNameTable(table, "TABLE", 3)
	if bound.Ambiguous || !bound.SourceAmbiguous || bound.Names["KNOWN"] != 1 || len(bound.Names) != 1 || len(diagnostics) != 2 {
		t.Fatalf("bound=%+v diagnostics=%v", bound, diagnostics)
	}
}

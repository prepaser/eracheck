package certificate

import (
	"strconv"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func aggregateEvidence(source string) []model.DeclarationEvidence {
	return []model.DeclarationEvidence{{At: model.Location{File: "vars.erh", Line: 1}, Source: source}}
}

func TestCharacterArrayMetadataHonorsLocalShadowing(t *testing.T) {
	semantic := model.SemanticResult{
		Functions: []model.FunctionSymbol{{Name: "MAIN"}, {Name: "OTHER"}},
		Globals:   []model.GlobalSymbol{{Name: "SHARED", Known: true, Count: 1, Dimensions: []int{2}, Evidence: aggregateEvidence("#DIM CHARADATA SHARED,2")}},
		Variables: []model.VariableSymbol{{Name: "SHARED", Function: "MAIN", Scope: model.VariableLocal, Count: 1, Dimensions: []int{2}, Evidence: aggregateEvidence("#DIM SHARED,2")}},
	}
	context := newRuntimeProofContext(model.IRReader{}, nil, semantic, model.LoaderFacts{})
	if got := context.CharacterArrayNames("MAIN"); len(got) != 0 {
		t.Fatalf("MAIN character arrays = %v, want none after local shadowing", got)
	}
	if got := context.CharacterArrayNames("OTHER"); len(got) != 1 || got[0] != "SHARED" {
		t.Fatalf("OTHER character arrays = %v, want SHARED", got)
	}
}

func TestCharacterEffectSymbolicDimensionAuthority(t *testing.T) {
	semantic := model.SemanticResult{
		Functions: []model.FunctionSymbol{{Name: "MAIN"}},
		Globals:   []model.GlobalSymbol{{Name: "SYMBOLIC", Known: false, UnknownArray: true, Count: 1, Evidence: aggregateEvidence("#DIM CHARADATA SYMBOLIC, LIMIT")}},
	}
	context := newRuntimeProofContext(model.IRReader{}, nil, semantic, model.LoaderFacts{})
	if _, ok := context.SummaryArrayDeclaration("MAIN", "SYMBOLIC"); ok {
		t.Fatal("symbolic CHARADATA dimension received an aggregate proof witness")
	}
	if got := context.CharacterArrayNames("MAIN"); len(got) != 1 || got[0] != "SYMBOLIC" {
		t.Fatalf("character invalidation names = %v, want SYMBOLIC", got)
	}
}

func TestCharacterArrayMetadataPreservesLocalOverridesAcrossCalls(t *testing.T) {
	semantic := model.SemanticResult{
		Functions: []model.FunctionSymbol{{Name: "MAIN"}, {Name: "OTHER"}},
		Globals: []model.GlobalSymbol{
			{Name: "SHARED", Known: true, Count: 1, Dimensions: []int{2}, Evidence: aggregateEvidence("#DIM CHARADATA SHARED,2")},
			{Name: "GLOBAL", Known: true, Count: 1, Dimensions: []int{2}, Evidence: aggregateEvidence("#DIM CHARADATA GLOBAL,2")},
		},
		Variables: []model.VariableSymbol{
			{Name: "SHARED", Function: "MAIN", Scope: model.VariableLocal, Count: 1, Dimensions: []int{2}, Evidence: aggregateEvidence("#DIM SHARED,2")},
			{Name: "LOCAL", Function: "MAIN", Scope: model.VariableLocal, Count: 1, Dimensions: []int{2}, Evidence: aggregateEvidence("#DIM CHARADATA LOCAL,2")},
		},
	}
	context := newRuntimeProofContext(model.IRReader{}, nil, semantic, model.LoaderFacts{})
	shared, ok := context.CharacterArrayMetadata("OTHER")
	if !ok || !characterArrayMetadataContains(shared, "SHARED") || !characterArrayMetadataContains(shared, "GLOBAL") {
		t.Fatalf("global metadata missing expected names: %+v", shared)
	}
	reused, ok := context.CharacterArrayMetadata("UNKNOWN")
	if !ok || !characterArrayMetadataContains(reused, "SHARED") || !characterArrayMetadataContains(reused, "GLOBAL") {
		t.Fatal("unshadowed function lost global metadata")
	}
	local, ok := context.CharacterArrayMetadata("MAIN")
	if !ok || characterArrayMetadataContains(local, "SHARED") || !characterArrayMetadataContains(local, "GLOBAL") || !characterArrayMetadataContains(local, "LOCAL") {
		t.Fatal("local shadowing metadata was not filtered per owner")
	}
	local, ok = context.CharacterArrayMetadata("MAIN")
	if !ok || characterArrayMetadataContains(local, "SHARED") || !characterArrayMetadataContains(local, "GLOBAL") || !characterArrayMetadataContains(local, "LOCAL") {
		t.Fatal("repeated local metadata lookup changed its contents")
	}
}

func BenchmarkCharacterArrayMetadataLookup(b *testing.B) {
	for _, count := range []int{100, 10000} {
		b.Run(strconv.Itoa(count), func(b *testing.B) {
			semantic := model.SemanticResult{Functions: []model.FunctionSymbol{{Name: "MAIN"}}}
			for i := 0; i < count; i++ {
				name := "USER_CHAR_" + strconv.Itoa(i)
				semantic.Globals = append(semantic.Globals, model.GlobalSymbol{Name: name, Known: true, Count: 1, Dimensions: []int{2}, Evidence: aggregateEvidence("#DIM CHARADATA " + name + ",2")})
			}
			semantic.Variables = []model.VariableSymbol{{Name: "USER_CHAR_0", Function: "MAIN", Scope: model.VariableLocal, Count: 1, Dimensions: []int{2}, Evidence: aggregateEvidence("#DIM USER_CHAR_0,2")}}
			context := newRuntimeProofContext(model.IRReader{}, nil, semantic, model.LoaderFacts{})
			b.ReportAllocs()
			for b.Loop() {
				if _, ok := context.CharacterArrayMetadata("MAIN"); !ok {
					b.Fatal("local metadata missing")
				}
				if _, ok := context.CharacterArrayMetadata("OTHER"); !ok {
					b.Fatal("global metadata missing")
				}
			}
		})
	}
}

package eval

import (
	"testing"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	model "github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestDeclaredCharacterArrayRankUsesCanonicalMetadata(t *testing.T) {
	folded := pkpolicy.NamePolicy{Variables: pkpolicy.NameMatchFold, Configured: true}
	reader := MapStateView{
		Values: abstractEnv{
			abstractCharacterArrayMetadataPrefix: characterArrayMetadataValue(abstractEnv{
				"USER_VALUES": constant(1),
				"UNKNOWN":     constant(0),
			}),
		},
		NamePolicy: folded,
	}
	if rank, declared := flowstate.DeclaredCharacterArrayRank(reader, "user_values"); !declared || rank != 1 {
		t.Fatalf("folded source CHARADATA rank = %d, declared=%t", rank, declared)
	}
	if rank, declared := flowstate.DeclaredCharacterArrayRank(reader, "UNKNOWN"); !declared || rank != 0 {
		t.Fatalf("unknown source CHARADATA rank = %d, declared=%t", rank, declared)
	}
	if rank, declared := flowstate.DeclaredCharacterArrayRank(reader, "MISSING"); declared || rank != 0 {
		t.Fatalf("missing source CHARADATA rank = %d, declared=%t", rank, declared)
	}
}

func TestDeclaredCharacterArrayRankRespectsExactNames(t *testing.T) {
	exact := pkpolicy.NamePolicy{Variables: pkpolicy.NameMatchExact, Configured: true}
	reader := MapStateView{
		Values: abstractEnv{
			abstractCharacterArrayMetadataPrefix: characterArrayMetadataValue(abstractEnv{
				"user_values": constant(1),
			}),
		},
		NamePolicy: exact,
	}
	if rank, declared := flowstate.DeclaredCharacterArrayRank(reader, "user_values"); !declared || rank != 1 {
		t.Fatalf("exact source CHARADATA rank = %d, declared=%t", rank, declared)
	}
	if rank, declared := flowstate.DeclaredCharacterArrayRank(reader, "USER_VALUES"); declared || rank != 0 {
		t.Fatalf("forged exact source CHARADATA rank = %d, declared=%t", rank, declared)
	}
}

func TestRuntimeCharacterMetadataStoresKnownAndUnknownRanks(t *testing.T) {
	evidence := func(source string) []model.DeclarationEvidence {
		return []model.DeclarationEvidence{{At: model.Location{File: "vars.erh", Line: 1}, Source: source}}
	}
	semantic := model.SemanticResult{
		Globals: []model.GlobalSymbol{
			{Name: "KNOWN", Known: false, Count: 1, Dimensions: []int{2, 3}, Evidence: evidence("#DIM CHARADATA KNOWN,2,3")},
			{Name: "UNKNOWN", Known: false, Count: 1, UnknownArray: true, Evidence: evidence("#DIM CHARADATA UNKNOWN, LIMIT")},
			{Name: "DUPLICATE", Known: true, Count: 2, Dimensions: []int{2}, Evidence: evidence("#DIM CHARADATA DUPLICATE,2")},
		},
	}
	context := flowcertificate.NewRuntimeProofContextWithPolicy(model.IRReader{}, nil, semantic, model.LoaderFacts{}, pkpolicy.NamePolicy{})
	metadata, ok := context.CharacterArrayMetadata("")
	if !ok {
		t.Fatal("character metadata missing")
	}
	reader := MapStateView{Values: abstractEnv{abstractCharacterArrayMetadataPrefix: metadata}}
	for _, test := range []struct {
		name string
		rank int
	}{
		{name: "KNOWN", rank: 2},
		{name: "UNKNOWN", rank: 0},
		{name: "DUPLICATE", rank: 0},
	} {
		rank, declared := flowstate.DeclaredCharacterArrayRank(reader, test.name)
		if !declared || rank != test.rank {
			t.Errorf("%s rank = %d, declared=%t; want %d, true", test.name, rank, declared, test.rank)
		}
	}
}

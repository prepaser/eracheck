package lineage

import (
	"fmt"
	"math"
	"testing"
)

func TestVerifyCharacterCount(t *testing.T) {
	catalog := CharacterCatalog{Complete: true, SPCharacters: CharacterSPEnabled, Sources: []CharacterCatalogSource{characterCatalogTestSource("normal.csv", "NO,1\nCFLAG,0,0\n", false), characterCatalogTestSource("sp.csv", "NO,2\nCFLAG,0,1\n", false)}}
	gameBase := GameBaseDefaultCharacterWitness{Identity: "CSV/GameBase.csv", Source: "最初からいるキャラ,2\n", SHA256: gameBaseDigest("最初からいるキャラ,2\n")}
	gameBaseZero := GameBaseDefaultCharacterWitness{Identity: "CSV/GameBase.csv", Source: "最初からいるキャラ,0\n", SHA256: gameBaseDigest("最初からいるキャラ,0\n")}
	for _, test := range []struct {
		name string
		w    CharacterCountWitness
		want bool
	}{
		{"reset", CharacterCountWitness{Source: "DELALLCHARA", Value: Constant(0)}, true},
		{"void add", CharacterCountWitness{Source: "ADDVOIDCHARA", Previous: Constant(2), Value: Constant(3)}, true},
		{"catalog normal add", CharacterCountWitness{Source: "ADDCHARA 1", Previous: Constant(2), Value: Constant(3), Catalog: catalog}, true},
		{"catalog SP add", CharacterCountWitness{Source: "ADDSPCHARA 2", Previous: Constant(2), Value: Constant(3), Catalog: catalog}, true},
		{"sequential copies", CharacterCountWitness{Source: "ADDCOPYCHARA 0, 1", Previous: Constant(1), Value: Constant(3)}, true},
		{"distinct deletes", CharacterCountWitness{Source: "DELCHARA 0, 2", Previous: Constant(3), Value: Constant(1)}, true},
		{"copy preserves", CharacterCountWitness{Source: "COPYCHARA 0, 1", Previous: Constant(2), Value: Constant(2)}, true},
		{"swap preserves", CharacterCountWitness{Source: "SWAPCHARA 1, 1", Previous: Constant(2), Value: Constant(2)}, true},
		{"pickup deduplicates", CharacterCountWitness{Source: "PICKUPCHARA 2, 2, 0", Previous: Constant(3), Value: Constant(2)}, true},
		{"default add", CharacterCountWitness{Source: "ADDDEFCHARA", Previous: Constant(0), Value: Constant(2), Catalog: catalog, GameBase: gameBase}, true},
		{"default add zero", CharacterCountWitness{Source: "ADDDEFCHARA", Previous: Constant(4), Value: Constant(5), Catalog: catalog, GameBase: gameBaseZero}, true},
		{"default add missing evidence", CharacterCountWitness{Source: "ADDDEFCHARA", Previous: Constant(0), Value: Constant(1), Catalog: catalog}, false},
		{"default add wrong count", CharacterCountWitness{Source: "ADDDEFCHARA", Previous: Constant(0), Value: Constant(1), Catalog: catalog, GameBase: gameBase}, false},
		{"default add overflow", CharacterCountWitness{Source: "ADDDEFCHARA", Previous: Constant(math.MaxInt), Value: Constant(math.MaxInt), Catalog: catalog, GameBase: gameBaseZero}, false},
		{"missing catalog entry", CharacterCountWitness{Source: "ADDCHARA 9", Previous: Constant(0), Value: Constant(1), Catalog: catalog}, false},
		{"dynamic add", CharacterCountWitness{Source: "ADDCHARA ID", Previous: Constant(0), Value: Constant(1), Catalog: catalog}, false},
		{"dynamic pickup", CharacterCountWitness{Source: "PICKUPCHARA TARGET", Previous: Constant(2), Value: Constant(1)}, false},
		{"special pickup", CharacterCountWitness{Source: "PICKUPCHARA MASTER", Previous: Constant(2), Value: Constant(1)}, false},
		{"zero pickup", CharacterCountWitness{Source: "PICKUPCHARA", Previous: Constant(2), Value: Constant(0)}, false},
		{"invalid delete", CharacterCountWitness{Source: "DELCHARA 2", Previous: Constant(2), Value: Constant(1)}, false},
		{"duplicate delete", CharacterCountWitness{Source: "DELCHARA 1, 1", Previous: Constant(2), Value: Constant(0)}, false},
		{"invalid copy", CharacterCountWitness{Source: "COPYCHARA 0, 2", Previous: Constant(2), Value: Constant(2)}, false},
		{"invalid sequential copy", CharacterCountWitness{Source: "ADDCOPYCHARA 1", Previous: Constant(1), Value: Constant(2)}, false},
		{"overflow", CharacterCountWitness{Source: "ADDVOIDCHARA", Previous: Constant(math.MaxInt), Value: Constant(math.MaxInt)}, false},
		{"catalog add overflow", CharacterCountWitness{Source: "ADDCHARA 1", Previous: Constant(math.MaxInt), Value: Constant(math.MaxInt), Catalog: catalog}, false},
		{"copy overflow", CharacterCountWitness{Source: "ADDCOPYCHARA 0", Previous: Constant(math.MaxInt), Value: Constant(math.MaxInt)}, false},
		{"literal overflow", CharacterCountWitness{Source: "PICKUPCHARA 999999999999999999999999999999", Previous: Constant(1), Value: Constant(1)}, false},
		{"unexpected delimiter", CharacterCountWitness{Source: "ADDVOIDCHARA,", Previous: Constant(2), Value: Constant(3)}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := VerifyCharacterCount(test.w); got != test.want {
				t.Fatalf("VerifyCharacterCount(%q) = %v, want %v", test.w.Source, got, test.want)
			}
		})
	}
}

func TestVerifyCharacterCountLiteralTransitions(t *testing.T) {
	for count := 1; count < 32; count++ {
		for index := 0; index < count; index++ {
			if !VerifyCharacterCount(CharacterCountWitness{Source: fmt.Sprintf("ADDCOPYCHARA %d", index), Previous: Constant(count), Value: Constant(count + 1)}) {
				t.Fatalf("copy index %d was not certified", index)
			}
			if !VerifyCharacterCount(CharacterCountWitness{Source: fmt.Sprintf("DELCHARA %d", index), Previous: Constant(count), Value: Constant(count - 1)}) {
				t.Fatalf("delete index %d was not certified", index)
			}
		}
	}
}

func FuzzVerifyCharacterCountRejectsZeroPickupResult(f *testing.F) {
	for _, source := range []string{"", "0", "TARGET", "0, 0", "0, 1", "-1"} {
		f.Add(source, 2)
	}
	f.Fuzz(func(t *testing.T, source string, previous int) {
		if VerifyCharacterCount(CharacterCountWitness{Source: "PICKUPCHARA " + source, Previous: Constant(previous), Value: Constant(0)}) {
			t.Fatalf("zero pickup result certified for %q with previous=%d", source, previous)
		}
	})
}

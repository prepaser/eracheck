package value

import "github.com/prepaser/eracheck/internal/proofkernel/storage"

func ExactOrdinaryArrayFact(fact string) bool {
	location := storage.ParseFact(fact)
	return location.ExactIndexes() && !CharacterArrayFact(fact)
}

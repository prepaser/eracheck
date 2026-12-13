package value

import (
	"strings"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
)

func CharacterArrayFact(name string) bool {
	location := storage.ParseFact(name)
	if !location.Array || !location.Indexed {
		return false
	}
	base := location.Base
	return base == strings.ToUpper(base) && model.IsCharacterVariable(base)
}

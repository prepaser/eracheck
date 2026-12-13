package symbols

import (
	"github.com/prepaser/eracheck/internal/model"
	"strings"
)

// InitializerValueCount follows the runtime's treatment of a
// single trailing separator: the empty final field is not an initializer.
// Interior empty fields and multiple trailing separators remain represented by
// their position so validation can reject them.
func InitializerValueCount(declaration model.DeclarationSyntax) int {
	valueCount, index := 0, 0
	declaration.EachInitializer(func(value string) bool {
		index++
		if strings.TrimSpace(value) != "" {
			valueCount = index
		}
		return true
	})
	return valueCount
}

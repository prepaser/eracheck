package value

import (
	"strings"
)

func ImmutableAbstractName(name string) bool {
	return name == AbstractFactsKey ||
		strings.HasPrefix(name, AbstractCharacterArrayMetadataPrefix) ||
		strings.HasPrefix(name, AbstractFunctionPrefix) ||
		strings.HasPrefix(name, AbstractUserFunctionPrefix) ||
		strings.HasPrefix(name, "$PUREFUNC:") ||
		strings.HasPrefix(name, SummaryFactPrefix) ||
		strings.HasPrefix(name, SummaryMetadataPrefix) ||
		strings.HasPrefix(name, AbstractDisabledPrefix) ||
		strings.HasPrefix(name, AbstractProfilePrefix) ||
		strings.HasPrefix(name, "$EXISTVAR:") ||
		name == "GAMEBASE_DEFAULTCHARA" ||
		strings.HasPrefix(name, "$CONTEXT:")
}

const AbstractCharacterArrayMetadataPrefix = "$CHARADATA:"

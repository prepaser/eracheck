package certificate

import (
	contracts "github.com/prepaser/eracheck/internal/contracts"
)

func ResourceMutationOperation(operation contracts.BuiltinResourceOperation) bool {
	return operation == contracts.BuiltinResourceCreate || operation == contracts.BuiltinResourceRelease
}

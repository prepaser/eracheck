package analysis

import (
	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
)

func (a *projectAnalyzer) compiletimeConstants(source map[string]int) map[string]int {
	result := cloneIntegerMap(source)
	for name, value := range map[string]int{"__INT_MAX__": expr.MaxInteger(), "__INT_MIN__": expr.MinInteger()} {
		key := a.names.Variable(name)
		if _, exists := result[key]; !exists {
			result[key] = value
		}
	}
	return result
}

func systemCompiletimeConstant(spec contracts.SystemVariableSpec) bool {
	switch spec.Name {
	case "RAND", "CHARANUM", "LASTLOAD_TEXT", "LASTLOAD_VERSION", "LASTLOAD_NO", "LINECOUNT", "ISTIMEOUT":
		return false
	default:
		return spec.Constant
	}
}

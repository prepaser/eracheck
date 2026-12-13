package analysis

import (
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

const commandArgumentsCannotBeOmitted = " arguments cannot be omitted"

func testSymbolIndex(names symbols.Policy, functions []model.FunctionSymbol, globals []model.GlobalSymbol) *symbols.Index {
	index := symbols.New(names)
	index.SetFunctions(functions)
	index.SetGlobals(globals)
	return index
}

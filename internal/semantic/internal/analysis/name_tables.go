package analysis

import (
	"maps"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func (a *projectAnalyzer) checkNameTables() {
	a.syncSymbolResult()
	// ERD readers intentionally defer bounds because declarations are parsed
	// after frontend loading. Rebuild each bound table here so rejected rows do
	// not participate in reverse-name ambiguity or alias facts.
	tables := a.loader.ERDNameTables
	tables.Tables = maps.Clone(tables.Tables)
	for key, table := range tables.Tables {
		if a.userTableBinder != nil && len(a.userTableBinder.sources[key]) != 0 {
			continue
		}
		index, exists := a.symbols.GlobalIndex(key.Variable)
		if !exists {
			continue
		}
		declaration := a.result.Globals[index]
		if declaration.Count != 1 || declaration.UnknownArray || key.Explicit && (len(declaration.Dimensions) < 2 || key.Dimension > len(declaration.Dimensions)) || !key.Explicit && len(declaration.Dimensions) != 1 {
			continue
		}
		bound := declaration.Dimensions[key.Dimension-1]
		boundTable, candidates := bindNameTable(table, key.Variable, bound)
		tables.Tables[key] = boundTable
		a.result.Candidates = append(a.result.Candidates, candidates...)
	}
	a.loader.ERDNameTables = tables
	a.result.BoundERDNameTables = tables
}

func bindNameTable(table model.NameTable, variable string, bound int) (model.NameTable, []model.DiagnosticCandidate) {
	return symbols.BindNameTable(table, variable, bound)
}

func (a *projectAnalyzer) namedArrayIndex(store expr.Reader, array model.ExprNode, id model.ExprID, index int) (int, bool) {
	node, ok := store.Expr(id)
	if !ok || node.Kind != model.ExprName && node.Kind != model.ExprString {
		return 0, false
	}
	name := a.names.Variable(store.Symbol(array.Symbol()))
	alias := store.Symbol(node.Symbol())
	declaration, declared := a.namedDeclaration(name)
	if !declared {
		if names := a.loader.Aliases[name]; names != nil {
			value, found := names[alias]
			return value, found
		}
		return 0, false
	}
	if declaration.Character {
		if index == 0 {
			return 0, false
		}
		index--
	}
	if len(declaration.Dimensions) == 1 {
		return symbols.ResolveERDIndexDefault(a.loader.ERDNameTables, name, declaration, alias)
	}
	return symbols.ResolveERDIndex(a.loader.ERDNameTables, name, declaration, alias, index+1)
}

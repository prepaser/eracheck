package symbols

import "github.com/prepaser/eracheck/internal/model"

func ResolveERDName(tables model.NameTables, variable string, declaration model.ValueDeclaration, index, dimension int) (string, bool) {
	return resolveERDName(tables, variable, declaration, index, dimension, true)
}
func ResolveERDNameDefault(tables model.NameTables, variable string, declaration model.ValueDeclaration, index int) (string, bool) {
	if len(declaration.Dimensions) != 1 {
		return "", false
	}
	return resolveERDName(tables, variable, declaration, index, 1, false)
}
func resolveERDName(tables model.NameTables, variable string, declaration model.ValueDeclaration, index, dimension int, explicit bool) (string, bool) {
	if !erdIndexInDeclaration(declaration, index, dimension, explicit) {
		return "", false
	}
	table, ok := tables.TableWithSuffix(variable, dimension, explicit)
	if !ok || table.Size > 0 && index >= table.Size {
		return "", false
	}
	return table.Name(index)
}
func ResolveERDIndex(tables model.NameTables, variable string, declaration model.ValueDeclaration, alias string, dimension int) (int, bool) {
	return resolveERDIndex(tables, variable, declaration, alias, dimension, true)
}
func ResolveERDIndexDefault(tables model.NameTables, variable string, declaration model.ValueDeclaration, alias string) (int, bool) {
	if len(declaration.Dimensions) != 1 {
		return 0, false
	}
	return resolveERDIndex(tables, variable, declaration, alias, 1, false)
}
func resolveERDIndex(tables model.NameTables, variable string, declaration model.ValueDeclaration, alias string, dimension int, explicit bool) (int, bool) {
	if !erdIndexInDeclaration(declaration, 0, dimension, explicit) {
		return 0, false
	}
	table, ok := tables.TableWithSuffix(variable, dimension, explicit)
	if !ok {
		return 0, false
	}
	index, ok := table.Lookup(alias)
	if !ok || index < 0 || index >= declaration.Dimensions[dimension-1] || table.Size > 0 && index >= table.Size {
		return 0, false
	}
	return index, true
}
func erdIndexInDeclaration(declaration model.ValueDeclaration, index, dimension int, explicit bool) bool {
	if declaration.UnknownArray || len(declaration.Dimensions) == 0 || index < 0 || dimension < 1 || dimension > 3 || dimension > len(declaration.Dimensions) || explicit && len(declaration.Dimensions) < 2 {
		return false
	}
	limit := declaration.Dimensions[dimension-1]
	return limit > 0 && index < limit
}

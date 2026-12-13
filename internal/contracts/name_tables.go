package contracts

import (
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

// StringIndexContract reports whether a literal formal index is present in a
// runtime CSV or ERD keyword table. Unknown user declarations stay admissible
// in the common profile, which cannot identify the selected runtime mapping.
func StringIndexContract(csv, erd model.NameTables) func(string, int, string) bool {
	return StringIndexContractWithDeclarations(csv, erd, nil)
}

func StringIndexContractWithDeclarations(
	csv, erd model.NameTables,
	declaration func(string) (model.ValueDeclaration, bool),
	engines ...string,
) func(string, int, string) bool {
	return StringIndexContractWithDeclarationsAndAliases(csv, erd, declaration, nil, engines...)
}

func StringIndexContractWithDeclarationsAndAliases(
	csv, erd model.NameTables,
	declaration func(string) (model.ValueDeclaration, bool),
	aliases map[string]map[string]int,
	engines ...string,
) func(string, int, string) bool {
	engine := ""
	if len(engines) > 0 {
		engine = strings.ToLower(model.TrimSyntaxSpace(engines[0], model.DefaultSyntaxPolicy()))
	}
	return func(variable string, dimension int, value string) bool {
		decl, known := model.ValueDeclaration{}, false
		if declaration != nil {
			decl, known = declaration(variable)
		}
		if declaration != nil && !supportsCustomStringIndex(engine, variable, known) {
			return false
		}
		if known && engine != "emuera-em" && engine != "emuera-1824" {
			return true
		}
		if known && decl.UnknownArray {
			return true
		}
		character := model.IsCharacterVariable(variable)
		if known {
			character = decl.Character
		}
		if lookupCSVNameTable(csv, variable, dimension, value, character, known, aliases) {
			return true
		}
		if dimension < 0 || character && dimension == 0 {
			return false
		}
		arrayDimension := dimension + 1
		if character {
			arrayDimension = dimension
		}
		for _, explicit := range erdTableForms(decl, known) {
			if table, ok := erd.TableWithSuffix(variable, arrayDimension, explicit); ok {
				if table.Ambiguous || table.SourceAmbiguous {
					return true
				}
				if _, found := table.Lookup(value); found {
					return true
				}
			}
		}
		return false
	}
}

func isBuiltinVariable(variable string) bool {
	_, ok := SystemVariable(strings.ToUpper(model.TrimSyntaxSpace(variable, model.DefaultSyntaxPolicy())))
	return ok
}

func supportsCustomStringIndex(engine, variable string, declared bool) bool {
	if !declared {
		if isBuiltinVariable(variable) {
			return true
		}
		return engine == "emuera-em"
	}
	return engine != "emuera-1824"
}

func lookupCSVNameTable(tables model.NameTables, variable string, dimension int, value string, character, declarationKnown bool, aliases map[string]map[string]int) bool {
	if dimension < 0 {
		return false
	}
	variable = strings.ToUpper(model.TrimSyntaxSpace(variable, model.DefaultSyntaxPolicy()))
	name, allowed := CSVStringIndexTarget(variable, dimension, character, declarationKnown)
	if !allowed {
		return false
	}
	table, ok := tables.TableWithSuffix(name, 0, false)
	if !ok || table.Ambiguous {
		return ok
	}
	_, ok = lookupNameTableValue(table, aliases[name], value)
	return ok || table.SourceAmbiguous
}

func lookupCSVNameTableValue(tables model.NameTables, variable string, dimension int, value string, character, declarationKnown bool, aliases map[string]map[string]int) (int, bool) {
	if dimension < 0 {
		return 0, false
	}
	variable = strings.ToUpper(model.TrimSyntaxSpace(variable, model.DefaultSyntaxPolicy()))
	name, allowed := CSVStringIndexTarget(variable, dimension, character, declarationKnown)
	if !allowed {
		return 0, false
	}
	table, ok := tables.TableWithSuffix(name, 0, false)
	if !ok {
		return 0, false
	}
	if table.Ambiguous {
		return 0, false
	}
	return lookupNameTableValue(table, aliases[name], value)
}

func lookupNameTableValue(table model.NameTable, aliases map[string]int, value string) (int, bool) {
	if index, ok := table.Lookup(value); ok {
		return index, true
	}
	if aliases != nil {
		index, ok := aliases[value]
		return index, ok
	}
	return 0, false
}

func ResolveStringIndexValue(
	csv, erd model.NameTables,
	variable string,
	dimension int,
	value string,
	character, declarationKnown bool,
) (int, bool) {
	return ResolveStringIndexValueWithDeclaration(csv, erd, variable, dimension, value,
		model.ValueDeclaration{Character: character}, declarationKnown, nil)
}

func ResolveStringIndexValueWithAliases(
	csv, erd model.NameTables,
	variable string,
	dimension int,
	value string,
	character, declarationKnown bool,
	aliases map[string]map[string]int,
) (int, bool) {
	return ResolveStringIndexValueWithDeclaration(csv, erd, variable, dimension, value,
		model.ValueDeclaration{Character: character}, declarationKnown, aliases)
}

func ResolveStringIndexValueWithDeclaration(
	csv, erd model.NameTables,
	variable string,
	dimension int,
	value string,
	declaration model.ValueDeclaration,
	declarationKnown bool,
	aliases map[string]map[string]int,
) (int, bool) {
	character := declaration.Character
	if index, ok := lookupCSVNameTableValue(csv, variable, dimension, value, character, declarationKnown, aliases); ok {
		return index, true
	}
	if dimension < 0 || character && dimension == 0 {
		return 0, false
	}
	arrayDimension := dimension + 1
	if character {
		arrayDimension = dimension
	}
	for _, explicit := range erdTableForms(declaration, declarationKnown) {
		table, ok := erd.TableWithSuffix(variable, arrayDimension, explicit)
		if !ok || table.Ambiguous {
			continue
		}
		if index, found := table.Lookup(value); found {
			return index, true
		}
	}
	return 0, false
}

func erdTableForms(declaration model.ValueDeclaration, known bool) []bool {
	if !known || len(declaration.Dimensions) == 0 {
		return []bool{false, true}
	}
	if len(declaration.Dimensions) == 1 {
		return []bool{false}
	}
	return []bool{true}
}

func CSVStringIndexTarget(variable string, dimension int, character, declarationKnown bool) (string, bool) {
	if declarationKnown {
		return variable, dimension == 1 && character || dimension == 0 && !character
	}
	switch variable {
	case "CDFLAG":
		switch dimension {
		case 1:
			return "CDFLAG1", true
		case 2:
			return "CDFLAG2", true
		default:
			return "", false
		}
	case "UP", "DOWN":
		return "PALAM", dimension == 0
	case "PALAM", "JUEL", "GOTJUEL", "CUP", "CDOWN":
		return "PALAM", dimension == 1
	case "ABL", "EXP", "TALENT", "MARK", "SOURCE", "EX", "NOWEX", "EQUIP", "TEQUIP", "CFLAG", "TCVAR", "CSTR", "STAIN":
		if variable == "NOWEX" {
			return "EX", dimension == 1
		}
		return variable, dimension == 1
	case "BASE", "MAXBASE", "DOWNBASE":
		return "BASE", dimension == 1
	case "LOSEBASE":
		return "BASE", dimension == 0
	case "FLAG", "TFLAG", "ITEM", "ITEMSALES", "ITEMPRICE", "STR", "TSTR", "SAVESTR", "GLOBAL", "GLOBALS", "DAY", "TIME", "MONEY":
		return csvNameTableBase(variable), dimension == 0
	case "TRAINNAME":
		return "TRAIN", dimension == 0
	}
	return variable, dimension == 0
}

func csvNameTableBase(variable string) string {
	switch variable {
	case "ITEMSALES", "ITEMPRICE":
		return "ITEM"
	default:
		return variable
	}
}

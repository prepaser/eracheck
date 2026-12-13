package engine

import (
	"strings"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

type summaryDeclarationIndex struct {
	catalog *proofsource.DeclarationCatalog
	sources []proofsource.GlobalDeclaration
	globals map[string]bool
	numeric map[string]bool
	locals  map[string]bool
}

func bindSummaryDeclarationIndex(function SummaryFunction) SummaryFunction {
	function.declarationIndex = nil
	var catalog *proofsource.DeclarationCatalog
	if function.RequireSourceDeclarations {
		if function.Context == nil {
			return function
		}
		catalog = function.Context.SourceCatalog()
		if catalog == nil || !catalog.HasPrivateSnapshot() {
			return function
		}
	}
	sources := summaryAuthenticatedGlobalSources(function)
	index := &summaryDeclarationIndex{
		catalog: catalog, sources: sources,
		globals: summaryGlobalDeclarations(sources, function.NamePolicy),
		numeric: make(map[string]bool), locals: make(map[string]bool),
	}
	for _, declaration := range sources {
		name := summaryDeclarationName(declaration.Source, function.NamePolicy)
		if index.globals[name] {
			index.numeric[name] = summaryNumericGlobalSource(declaration.Source)
		}
	}
	for _, declaration := range function.Declarations {
		if name := summaryDeclarationName(declaration, function.NamePolicy); name != "" {
			index.locals[name] = true
		}
	}
	function.declarationIndex = index
	return function
}

func (function SummaryFunction) declarationIndexCurrent() bool {
	index := function.declarationIndex
	if index == nil {
		return false
	}
	if !function.RequireSourceDeclarations {
		return index.catalog == nil
	}
	return function.Context != nil && function.Context.SourceCatalog() == index.catalog && index.catalog != nil && index.catalog.Usable()
}

func summaryNumericGlobalSource(source string) bool {
	command, rest := sourceCommand(strings.TrimSpace(source))
	if command != "#DIM" || proofsource.DeclarationIsCharacterData(source) {
		return false
	}
	before, _, _ := strings.Cut(rest, "=")
	parts, ok := syntax.SplitTopLevel(before)
	if !ok || len(parts) == 0 || len(parts) > 2 {
		return false
	}
	fields := strings.Fields(parts[0])
	if len(fields) == 0 {
		return false
	}
	for _, modifier := range fields[:len(fields)-1] {
		switch strings.ToUpper(modifier) {
		case "GLOBAL", "SAVEDATA":
		default:
			return false
		}
	}
	return true
}

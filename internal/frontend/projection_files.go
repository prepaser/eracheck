package frontend

import proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

func ProjectionFiles(loaded Result, names []string) (map[string]bool, bool) {
	raws, ok := projectionRaws(loaded)
	if !ok {
		return nil, false
	}
	choice := make(map[string]bool, len(names))
	for _, name := range names {
		choice[name] = false
	}
	mask, ok := proofsource.ConditionalProjectionFiles(raws, choice)
	if !ok {
		return nil, false
	}
	files := make(map[string]bool)
	for i, file := range loaded.Project.SourceView() {
		if mask[i] {
			files[file.Path] = true
		}
	}
	return files, true
}

func ProjectionUnitGroups(loaded Result) ([]proofsource.ConditionalUnitGroup, bool) {
	raws, ok := projectionRaws(loaded)
	if !ok {
		return nil, false
	}
	return proofsource.ConditionalUnitGroups(raws)
}

func ProjectionUnitChoices(loaded Result, group proofsource.ConditionalUnitGroup, debug bool, limit int) ([]map[string]bool, bool) {
	raws, ok := projectionRaws(loaded)
	if !ok {
		return nil, false
	}
	return proofsource.ConditionalUnitChoices(raws, group, debug, limit)
}

func IndependentChoices(loaded Result, groups []proofsource.ConditionalUnitGroup, debug bool, budget int) ([]map[string]bool, bool) {
	raws, ok := projectionRaws(loaded)
	if !ok {
		return nil, false
	}
	return proofsource.IndependentChoices(raws, groups, debug, budget)
}

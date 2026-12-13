package symbols

import (
	"fmt"
	"slices"
	"sort"

	"github.com/prepaser/eracheck/internal/model"
)

// BindNameTable applies declaration bounds and preserves source-level
// duplicate/ambiguity evidence for reverse lookups.
func BindNameTable(table model.NameTable, variable string, bound int) (model.NameTable, []model.DiagnosticCandidate) {
	if table.CommonDecoded && !table.Ambiguous {
		boundTable := table
		boundTable.Size = bound
		boundTable.Names = make(map[string]int)
		boundTable.Indices = make(map[int]string)
		boundTable.AmbiguousIndices = make(map[int]bool)
		for name, index := range table.Names {
			if index >= 0 && index < bound {
				boundTable.Names[name] = index
			}
		}
		for index, name := range table.Indices {
			if index >= 0 && index < bound {
				boundTable.Indices[index] = name
			}
		}
		for index := range table.AmbiguousIndices {
			if index >= 0 && index < bound {
				boundTable.AmbiguousIndices[index] = true
			}
		}
		boundTable.Rows = nil
		boundTable.Candidates = slices.DeleteFunc(slices.Clone(table.Candidates), func(candidate model.DiagnosticCandidate) bool {
			return slices.Contains(table.DuplicateCandidates, candidate)
		})
		boundTable.DuplicateCandidates = nil
		boundTable.DuplicateIndexCandidates = nil
		for _, row := range table.Rows {
			if row.Index < 0 || row.Index >= bound {
				boundTable.Candidates = append(boundTable.Candidates, model.DiagnosticCandidate{At: model.Location{File: row.Source, Line: row.Line, Column: 1}, Code: "ERA158", Message: fmt.Sprintf("name table index %d is outside %s size %d", row.Index, variable, bound)})
				continue
			}
			boundTable.Rows = append(boundTable.Rows, row)
		}
		return boundTable, boundTable.Candidates
	}
	boundTable := table
	boundTable.Size = bound
	boundTable.Rows = make([]model.NameTableRow, 0, len(table.Rows))
	boundTable.Names = make(map[string]int)
	boundTable.Indices = make(map[int]string)
	boundTable.AmbiguousIndices = make(map[int]bool)
	boundTable.Candidates = nil
	boundTable.DuplicateCandidates = nil
	boundTable.DuplicateIndexCandidates = nil
	boundTable.Ambiguous = table.SourceAmbiguous || table.Ambiguous && len(table.DuplicateCandidates) == 0

	duplicateCandidates := make(map[model.DiagnosticCandidate]struct{}, len(table.DuplicateCandidates))
	for _, candidate := range table.DuplicateCandidates {
		duplicateCandidates[candidate] = struct{}{}
	}
	for _, candidate := range table.Candidates {
		if _, duplicate := duplicateCandidates[candidate]; !duplicate {
			boundTable.Candidates = append(boundTable.Candidates, candidate)
		}
	}
	type sourceTable struct {
		names map[int]string
		rows  map[int]model.NameTableRow
	}
	sources := map[string]*sourceTable{}
	order := make([]string, 0, len(table.Sources))
	byIndex := make(map[model.Location]model.DiagnosticCandidate, len(table.DuplicateIndexCandidates))
	byName := make(map[model.Location]model.DiagnosticCandidate, len(table.DuplicateCandidates))
	for _, candidate := range table.DuplicateIndexCandidates {
		byIndex[candidate.At] = candidate
	}
	for _, candidate := range table.DuplicateCandidates {
		if _, duplicate := byIndex[candidate.At]; !duplicate {
			byName[candidate.At] = candidate
		}
	}
	for _, row := range table.Rows {
		if row.Index < 0 || row.Index >= bound {
			file := row.Source
			if file == "" && len(table.Sources) > 0 {
				file = table.Sources[0].Identity
			}
			boundTable.Candidates = append(boundTable.Candidates, model.DiagnosticCandidate{At: model.Location{File: file, Line: row.Line, Column: 1}, Code: "ERA158", Message: fmt.Sprintf("name table index %d is outside %s size %d", row.Index, variable, bound)})
			continue
		}
		boundTable.Rows = append(boundTable.Rows, row)
		source := row.Source
		if source == "" && len(table.Sources) == 1 {
			source = table.Sources[0].Identity
		}
		current := sources[source]
		if current == nil {
			current = &sourceTable{names: map[int]string{}, rows: map[int]model.NameTableRow{}}
			sources[source] = current
			order = append(order, source)
		}
		if _, duplicate := current.names[row.Index]; duplicate {
			if candidate, ok := byIndex[model.Location{File: row.Source, Line: row.Line, Column: 1}]; ok {
				appendNameTableDuplicate(&boundTable, candidate, true)
			}
		}
		current.names[row.Index], current.rows[row.Index] = row.Name, row
	}
	indices := make(map[string][]int, len(sources))
	for source, current := range sources {
		for index := range current.names {
			indices[source] = append(indices[source], index)
		}
		sort.Ints(indices[source])
	}
	indexSources := map[int]string{}
	for _, source := range order {
		current := sources[source]
		for _, index := range indices[source] {
			name, row := current.names[index], current.rows[index]
			if name == "" {
				continue
			}
			if previousSource, exists := indexSources[index]; exists && previousSource != source {
				previous := boundTable.Indices[index]
				if previous != name {
					boundTable.AmbiguousIndices[index] = true
				} else {
					boundTable.Ambiguous = true
					appendNameTableNameDuplicate(&boundTable, byName, byIndex, row, name, index, index)
					continue
				}
			} else if _, exists := indexSources[index]; !exists {
				indexSources[index] = source
				boundTable.Indices[index] = name
			}
			if previous, exists := boundTable.Names[name]; exists {
				if previous != index || indexSources[index] != source {
					boundTable.Ambiguous = true
					appendNameTableNameDuplicate(&boundTable, byName, byIndex, row, name, previous, index)
				}
				continue
			}
			boundTable.Names[name] = index
		}
	}
	return boundTable, boundTable.Candidates
}

func appendNameTableDuplicate(table *model.NameTable, candidate model.DiagnosticCandidate, index bool) {
	table.Candidates = append(table.Candidates, candidate)
	table.DuplicateCandidates = append(table.DuplicateCandidates, candidate)
	if index {
		table.DuplicateIndexCandidates = append(table.DuplicateIndexCandidates, candidate)
	}
}
func appendNameTableNameDuplicate(table *model.NameTable, byName, byIndex map[model.Location]model.DiagnosticCandidate, row model.NameTableRow, name string, previous, index int) {
	location := model.Location{File: row.Source, Line: row.Line, Column: 1}
	if candidate, ok := byName[location]; ok {
		appendNameTableDuplicate(table, candidate, false)
		return
	}
	if candidate, ok := byIndex[location]; ok {
		appendNameTableDuplicate(table, candidate, true)
		return
	}
	appendNameTableDuplicate(table, model.DiagnosticCandidate{At: location, Code: "ERA160", Message: fmt.Sprintf("duplicate name %q maps to both %d and %d", name, previous, index)}, false)
}

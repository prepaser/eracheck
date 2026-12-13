package analysis

import (
	"fmt"
	"maps"
	"sort"

	"github.com/prepaser/eracheck/internal/model"
)

type userTableRegistration struct {
	key        model.NameTableKey
	bound      int
	orderKnown bool
	sources    []model.UserTableSource
}

type userTableBinder struct {
	sources       map[model.NameTableKey][]model.UserTableSource
	registrations []userTableRegistration
	possible      map[string]uint8
	unresolved    map[string]uint8
	bound         map[model.NameTableKey]bool
	candidates    []model.DiagnosticCandidate
	seen          map[model.DiagnosticCandidate]bool
	incomplete    bool
	finished      bool
}

func (a *projectAnalyzer) prepareUserTableBinding() {
	if a.userTableBinder != nil {
		return
	}
	b := &userTableBinder{
		sources:  make(map[model.NameTableKey][]model.UserTableSource),
		possible: make(map[string]uint8), unresolved: make(map[string]uint8),
		bound: make(map[model.NameTableKey]bool), seen: make(map[model.DiagnosticCandidate]bool),
		incomplete: a.loader.UserTableSourcesUnknown,
	}
	for _, source := range a.loader.UserTableSources {
		b.sources[source.Key] = append(b.sources[source.Key], source)
	}
	a.userTableBinder = b
	if len(b.sources) != 0 || b.incomplete {
		a.loader.ERDNameTables.Tables = maps.Clone(a.loader.ERDNameTables.Tables)
		if a.loader.ERDNameTables.Tables == nil {
			a.loader.ERDNameTables.Tables = make(map[model.NameTableKey]model.NameTable)
		}
		for key := range b.sources {
			delete(a.loader.ERDNameTables.Tables, key)
		}
	}
}

func (a *projectAnalyzer) setPossibleUserTableNames(ranks map[string]uint8, incomplete bool) {
	a.prepareUserTableBinding()
	for name, mask := range ranks {
		a.userTableBinder.possible[model.InvariantUpper(name)] |= mask
	}
	a.userTableBinder.incomplete = a.userTableBinder.incomplete || incomplete
}

func (a *projectAnalyzer) markPossibleUserTables(name string) {
	a.prepareUserTableBinding()
	if name == "" {
		a.userTableBinder.incomplete = true
		return
	}
	a.userTableBinder.unresolved[model.InvariantUpper(name)] |= 7
}

func userTableKeys(name string, dimensions []int) []model.NameTableKey {
	name = model.InvariantUpper(name)
	switch len(dimensions) {
	case 1:
		return []model.NameTableKey{{Variable: name, Dimension: 1}}
	case 2, 3:
		keys := make([]model.NameTableKey, len(dimensions))
		for i := range keys {
			keys[i] = model.NameTableKey{Variable: name, Dimension: i + 1, Explicit: true}
		}
		return keys
	default:
		return nil
	}
}

func (a *projectAnalyzer) bindRegisteredUserTables(name string, dimensions []int, definite, orderKnown bool) {
	a.prepareUserTableBinding()
	if !definite {
		a.markPossibleUserTables(name)
		return
	}
	b := a.userTableBinder
	for _, key := range userTableKeys(name, dimensions) {
		sources := b.sources[key]
		if len(sources) == 0 {
			continue
		}
		bound := dimensions[key.Dimension-1]
		if bound <= 0 {
			a.markPossibleUserTables(name)
			continue
		}
		combined := combineUserTables(key, sources)
		if b.incomplete {
			combined.SourceAmbiguous = true
		}
		value, _ := bindNameTable(combined, key.Variable, bound)
		if b.bound[key] {
			value.Ambiguous, value.SourceAmbiguous = true, true
		}
		b.bound[key] = true
		a.loader.ERDNameTables.Tables[key] = value
		b.registrations = append(b.registrations, userTableRegistration{key: key, bound: bound, orderKnown: orderKnown, sources: sources})
	}
}

func combineUserTables(key model.NameTableKey, sources []model.UserTableSource) model.NameTable {
	table := model.NameTable{Variable: key.Variable, Dimension: key.Dimension, Explicit: key.Explicit, CaseSensitive: true}
	for i, source := range sources {
		current := source.Table
		if i == 0 {
			table.FullSpace = current.FullSpace
			table.ContinuationReplacement = current.ContinuationReplacement
			table.ContinuationReplacementKnown = current.ContinuationReplacementKnown
		}
		table.SourceAmbiguous = table.SourceAmbiguous || current.SourceAmbiguous || source.PrimaryUnknown || source.PrimaryExcluded
		table.Ambiguous = table.Ambiguous || current.Ambiguous
		table.Rows = append(table.Rows, current.Rows...)
		table.Sources = append(table.Sources, current.Sources...)
		table.Candidates = append(table.Candidates, current.Candidates...)
		table.DuplicateCandidates = append(table.DuplicateCandidates, current.DuplicateCandidates...)
		table.DuplicateIndexCandidates = append(table.DuplicateIndexCandidates, current.DuplicateIndexCandidates...)
	}
	return table
}

func (a *projectAnalyzer) finishUserTableBinding(unresolved map[string]uint8, incomplete bool) {
	a.prepareUserTableBinding()
	b := a.userTableBinder
	if b.finished {
		return
	}
	b.finished = true
	b.incomplete = b.incomplete || incomplete
	b.unresolved = make(map[string]uint8, len(unresolved))
	for name, mask := range unresolved {
		b.unresolved[model.InvariantUpper(name)] |= mask
	}
	entries := b.reachedSources()
	b.replayAliases(entries)
	a.result.Candidates = append(a.result.Candidates, b.candidates...)
	a.result.BoundERDNameTables = a.loader.ERDNameTables
}

func (a *projectAnalyzer) userTableCandidates() []model.DiagnosticCandidate {
	if a.userTableBinder == nil {
		return nil
	}
	return append([]model.DiagnosticCandidate(nil), a.userTableBinder.candidates...)
}

func (b *userTableBinder) add(candidate model.DiagnosticCandidate) {
	if !b.seen[candidate] {
		b.seen[candidate] = true
		b.candidates = append(b.candidates, candidate)
	}
}

type userTableAliasSource struct {
	source       model.UserTableSource
	registration int
	orderKnown   bool
	kindCount    int
	reached      bool
}

func (b *userTableBinder) reachedSources() []userTableAliasSource {
	var entries []userTableAliasSource
	for registration, current := range b.registrations {
		counts := map[bool]int{}
		for _, source := range current.sources {
			counts[source.ERD]++
		}
		primary := make([]primaryPossibility, len(current.sources))
		var all, erd primaryCounts
		for i, source := range current.sources {
			primary[i] = primarySourceNames(source, current.bound)
			all.add(primary[i])
			if source.ERD {
				erd.add(primary[i])
			}
		}
		priorNames := make(map[string]bool)
		priorUncertain := false
		aborted := false
		for sourceIndex, source := range current.sources {
			if aborted {
				break
			}
			possible := all
			if source.ERD {
				possible = erd
			}
			certain := !possible.preempts(primary[sourceIndex])
			if source.PrimaryExcluded || source.PrimaryUnknown {
				priorUncertain = true
				entries = append(entries, userTableAliasSource{source: source, registration: registration, orderKnown: current.orderKnown, kindCount: counts[source.ERD]})
				continue
			}
			bound, candidates := bindNameTable(source.Table, current.key.Variable, current.bound)
			if certain {
				for _, candidate := range candidates {
					b.add(candidate)
				}
				if source.PrimaryError != nil {
					b.add(*source.PrimaryError)
				}
			}
			if source.PrimaryError == nil {
				entries = append(entries, userTableAliasSource{source: source, registration: registration, orderKnown: current.orderKnown, kindCount: counts[source.ERD], reached: certain})
			}
			indices := make([]int, 0, len(bound.Indices))
			for index := range bound.Indices {
				indices = append(indices, index)
			}
			sort.Ints(indices)
			currentNames := make(map[string]bool, len(indices))
			for _, index := range indices {
				name := bound.Indices[index]
				if name == "" {
					continue
				}
				if priorNames[name] {
					if !priorUncertain && counts[source.ERD] == 1 {
						b.add(model.DiagnosticCandidate{At: model.Location{File: source.PrimaryPath, Line: 1, Column: 1}, Code: "ERA160", Message: fmt.Sprintf("duplicate name %q in %s", name, current.key.Variable)})
						aborted = true
					}
					break
				}
				if currentNames[name] {
					if counts[source.ERD] == 1 {
						aborted = true
					} else {
						priorUncertain = true
					}
					break
				}
				currentNames[name] = true
			}
			for name := range currentNames {
				priorNames[name] = true
			}
			if counts[source.ERD] > 1 {
				priorUncertain = true
			}
		}
	}
	return entries
}

type primaryPossibility struct {
	names   map[string]int
	unknown bool
}

type primaryCounts struct {
	names      map[string]int
	duplicates int
	unknown    int
}

func primarySourceNames(source model.UserTableSource, bound int) primaryPossibility {
	possible := primaryPossibility{names: make(map[string]int), unknown: source.PrimaryUnknown || source.PrimaryExcluded}
	if !possible.unknown {
		table, _ := bindNameTable(source.Table, source.Key.Variable, bound)
		for _, name := range table.Indices {
			if name != "" {
				possible.names[name]++
			}
		}
	}
	return possible
}

func (counts *primaryCounts) add(possible primaryPossibility) {
	if counts.names == nil {
		counts.names = make(map[string]int)
	}
	if possible.unknown {
		counts.unknown++
	}
	for name, count := range possible.names {
		before := counts.names[name]
		counts.names[name] += count
		if before < 2 && counts.names[name] >= 2 {
			counts.duplicates++
		}
	}
}

func (counts primaryCounts) preempts(current primaryPossibility) bool {
	unknown := counts.unknown
	if current.unknown {
		unknown--
	}
	if unknown != 0 {
		return true
	}
	duplicates := counts.duplicates
	for name, count := range current.names {
		if counts.names[name] >= 2 && counts.names[name]-count < 2 {
			duplicates--
		}
	}
	return duplicates != 0
}

func userTableCanBind(key model.NameTableKey, ranks uint8) bool {
	if !key.Explicit {
		return ranks&1 != 0
	}
	if key.Dimension < 1 || key.Dimension > 3 {
		return false
	}
	for rank := max(2, key.Dimension); rank <= 3; rank++ {
		if ranks&(1<<uint(rank-1)) != 0 {
			return true
		}
	}
	return false
}

func aliasPossible(source model.UserTableSource, names map[string]bool) bool {
	if source.PrimaryError != nil {
		return false
	}
	if source.PrimaryExcluded || source.CompanionUnknown {
		return true
	}
	if source.CompanionPath == "" {
		return false
	}
	if source.PrimaryUnknown {
		return true
	}
	seen := make(map[string]bool)
	for _, event := range source.CompanionEvents {
		if event.Issue != nil {
			if event.Issue.Code == "ERA158" || event.Issue.Code == "ERA159" {
				break
			}
			continue
		}
		if seen[event.Name] {
			break
		}
		seen[event.Name] = true
		names[event.Name] = true
	}
	return false
}

type aliasPossibility struct {
	names map[string]bool
	any   bool
}

type aliasCounts struct {
	names map[string]int
	any   int
}

func (counts *aliasCounts) add(possibility aliasPossibility) {
	if counts.names == nil {
		counts.names = make(map[string]int)
	}
	for name := range possibility.names {
		counts.names[name]++
	}
	if possibility.any {
		counts.any++
	}
}

func (b *userTableBinder) replayAliases(entries []userTableAliasSource) {
	unresolved := aliasPossibility{names: make(map[string]bool), any: b.incomplete}
	for key, sources := range b.sources {
		if userTableCanBind(key, b.unresolved[key.Variable]) {
			for _, source := range sources {
				unresolved.any = aliasPossible(source, unresolved.names) || unresolved.any
			}
		}
	}
	possibilities := make([]aliasPossibility, len(entries))
	var all, unordered aliasCounts
	for i, entry := range entries {
		possible := aliasPossibility{names: make(map[string]bool)}
		possible.any = aliasPossible(entry.source, possible.names)
		possibilities[i] = possible
		all.add(possible)
		if !entry.orderKnown {
			unordered.add(possible)
		}
	}
	var prior aliasCounts
	priorMust := make(map[string]bool)
	for start := 0; start < len(entries); {
		end := start + 1
		for end < len(entries) && entries[end].registration == entries[start].registration {
			end++
		}
		var group, erd, csv aliasCounts
		for i := start; i < end; i++ {
			group.add(possibilities[i])
			if entries[i].source.ERD {
				erd.add(possibilities[i])
			} else {
				csv.add(possibilities[i])
			}
		}
		groupMust := make(map[string]bool)
		erdMust := make(map[string]bool)
		for i := start; i < end; i++ {
			current := entries[i]
			if !current.reached || current.source.CompanionPath == "" {
				continue
			}
			local := make(map[string]bool)
			indices := make(map[int]bool)
			reached := true
			for _, event := range current.source.CompanionEvents {
				if event.Issue != nil {
					if reached {
						b.add(*event.Issue)
					}
					if event.Issue.Code == "ERA158" || event.Issue.Code == "ERA159" {
						break
					}
					continue
				}
				if indices[event.Index] && reached {
					b.add(model.DiagnosticCandidate{At: event.At, Code: "ERA160", Message: fmt.Sprintf("duplicate CSV alias index %d", event.Index)})
				}
				indices[event.Index] = true
				must := local[event.Name] || current.orderKnown && priorMust[event.Name] || !current.source.ERD && erdMust[event.Name]
				if must && reached {
					b.add(model.DiagnosticCandidate{At: event.At, Code: "ERA160", Message: fmt.Sprintf("duplicate CSV alias %q", event.Name)})
					break
				}
				if local[event.Name] {
					break
				}
				local[event.Name] = true
				own := 0
				if possibilities[i].names[event.Name] {
					own = 1
				}
				ownAny := 0
				if possibilities[i].any {
					ownAny = 1
				}
				may, any := 0, 0
				if current.orderKnown {
					may = unordered.names[event.Name] + prior.names[event.Name] + group.names[event.Name] - own
					any = unordered.any + prior.any + group.any - ownAny
				} else {
					may = all.names[event.Name] - own
					any = all.any - ownAny
				}
				if current.source.ERD {
					may -= csv.names[event.Name]
					any -= csv.any
				}
				if unresolved.any || unresolved.names[event.Name] || any > 0 || may > 0 {
					reached = false
				}
				if reached {
					groupMust[event.Name] = true
					if current.source.ERD {
						erdMust[event.Name] = true
					}
				}
			}
		}
		if entries[start].orderKnown {
			for i := start; i < end; i++ {
				prior.add(possibilities[i])
			}
			for name := range groupMust {
				priorMust[name] = true
			}
		}
		start = end
	}
}

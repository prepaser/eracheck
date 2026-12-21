package analyzer

import (
	"reflect"
	"slices"
	"strings"

	"github.com/prepaser/eracheck/internal/flow"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/semantic"
	"github.com/prepaser/eracheck/internal/stagemetrics"
)

type projectionGroup struct {
	names        []string
	choices      int
	wholeChoices int
	assignments  []map[string]bool
	files        map[string]bool
	units        map[string][]proofsource.ConditionalUnit
}

func (g projectionGroup) includes(file string, line int) bool {
	if g.files != nil && !g.files[file] {
		return false
	}
	if g.units == nil {
		return true
	}
	for _, u := range g.units[file] {
		if line >= int(u.First) && line <= int(u.Last) {
			return true
		}
	}
	return false
}

func projectionSchedule(loaded frontend.Result, config model.Config) []projectionGroup {
	if !model.AnalysisPolicyFor(config.AnalysisLevel).LocalFlow || config.Defines != nil || loaded.IncompleteAuxiliaryData || !loaded.Runtime.AbstractNamesSupported() {
		return nil
	}
	names, ok := frontend.ProjectionNames(loaded)
	if !ok || len(names) == 0 {
		return nil
	}
	// Whole source processing and affected statements determine the budget.
	size, statements := 0, 0
	for _, file := range loaded.Project.SourceView() {
		size += len(file.Text)
		statements += len(file.Lines)
	}
	budget := max(4, min((64<<20)/max(size, 1), 4*statements))
	count := func(group []string) int {
		n := 1
		for range group {
			if n > budget/2 {
				return 0
			}
			n *= 2
		}
		return n
	}
	units, grouped := frontend.ProjectionUnitGroups(loaded)
	if grouped {
		if assignments, ok := frontend.IndependentChoices(loaded, units, config.Debug, budget); ok {
			var selected []proofsource.ConditionalUnit
			for _, group := range units {
				selected = append(selected, group.Units...)
			}
			group := scheduledUnits(loaded, names, selected, assignments)
			group.wholeChoices = count(names)
			return []projectionGroup{group}
		}
	}
	if n := count(names); n != 0 {
		return []projectionGroup{{names: names, choices: n}}
	}
	groups, ok := frontend.ProjectionGroups(loaded)
	if !ok {
		return nil
	}
	var result []projectionGroup
	var oversized bool
	for _, group := range groups {
		if budget < 2 {
			break
		}
		n := count(group)
		if n == 0 {
			oversized = true
			continue
		}
		files, ok := frontend.ProjectionFiles(loaded, group)
		if !ok {
			continue
		}
		result = append(result, projectionGroup{names: group, choices: n, files: files})
		budget -= n
	}
	if oversized && grouped && budget >= 2 {
		result = append(result, scheduleProjectionUnits(loaded, units, config.Debug, budget, result)...)
	}
	return result
}

func scheduleProjectionUnits(loaded frontend.Result, units []proofsource.ConditionalUnitGroup, debug bool, budget int, existing []projectionGroup) []projectionGroup {
	var result []projectionGroup
	used := 0
	for _, group := range units {
		if budget-used < 1 {
			break
		}
		assignments, ok := frontend.ProjectionUnitChoices(loaded, group, debug, budget-used)
		if !ok {
			continue
		}
		scheduled := scheduledUnits(loaded, group.Names, group.Units, assignments)
		duplicate := false
		for _, previous := range existing {
			for path := range scheduled.files {
				if previous.files[path] {
					duplicate = true
					break
				}
			}
		}
		if duplicate {
			continue
		}
		result = append(result, scheduled)
		used += len(assignments)
	}
	return result
}

func scheduledUnits(loaded frontend.Result, names []string, units []proofsource.ConditionalUnit, assignments []map[string]bool) projectionGroup {
	sources := loaded.Project.SourceView()
	paths := make(map[string]bool)
	ranges := make(map[string][]proofsource.ConditionalUnit)
	for _, u := range units {
		path := sources[u.File].Path
		paths[path] = true
		ranges[path] = append(ranges[path], u)
	}
	return projectionGroup{names: names, choices: len(assignments), assignments: assignments, files: paths, units: ranges}
}

type projectedSite struct {
	diagnostics  []Diagnostic
	outcomes     []ProofOutcomeAuditRecord
	regions      []ERA200AuditRecord
	selectors    []SelectorAuditRecord
	suppressions []model.SuppressionAuditRecord
	lineage      []LineageSuppressionAuditRecord
}

type projectedSites map[model.Location]*projectedSite

func indexProjection(result Result, audit AnalysisAudit, group projectionGroup) projectedSites {
	sites := make(projectedSites)
	site := func(file string, line, column int) *projectedSite {
		if !group.includes(file, line) {
			return nil
		}
		at := model.Location{File: file, Line: line, Column: column}
		if sites[at] == nil {
			sites[at] = &projectedSite{}
		}
		return sites[at]
	}
	for _, d := range result.Diagnostics {
		entry := site(d.File, d.Line, d.Column)
		if entry == nil {
			continue
		}
		entry.diagnostics = append(entry.diagnostics, d)
	}
	for _, r := range audit.ProofOutcomes {
		entry := site(r.File, r.Line, r.Column)
		if entry == nil {
			continue
		}
		r.CandidateID = 0
		entry.outcomes = append(entry.outcomes, r)
	}
	for _, r := range audit.ERA200 {
		entry := site(r.File, r.Line, r.Column)
		if entry == nil {
			continue
		}
		entry.regions = append(entry.regions, r)
	}
	for _, r := range audit.Selectors {
		entry := site(r.File, r.ReadLine, r.ReadColumn)
		if entry == nil {
			continue
		}
		entry.selectors = append(entry.selectors, r)
	}
	for _, r := range audit.Suppressions {
		entry := site(r.File, r.Line, r.Column)
		if entry == nil {
			continue
		}
		entry.suppressions = append(entry.suppressions, r)
	}
	for _, r := range audit.LineageSuppressions {
		entry := site(r.File, r.Line, r.Column)
		if entry == nil {
			continue
		}
		entry.lineage = append(entry.lineage, r)
	}
	return sites
}

// Disagreement at one location must not discard an independent proof.
// A nil entry means at least one projection disagreed, including on presence.
func (sites projectedSites) intersect(other projectedSites) {
	for at, left := range sites {
		right := other[at]
		if left == nil || right == nil || len(left.regions) != len(right.regions) {
			sites[at] = nil
			continue
		}
		for i := range left.regions {
			origins := left.regions[i].Origins
			for _, o := range right.regions[i].Origins {
				if !slices.Contains(origins, o) {
					origins = append(origins, o)
				}
			}
			left.regions[i].Origins, right.regions[i].Origins = origins, origins
		}
		if !reflect.DeepEqual(left, right) {
			sites[at] = nil
		}
	}
	for at := range other {
		if _, ok := sites[at]; !ok {
			sites[at] = nil
		}
	}
}

func (g projectionGroup) withDependencies(cache *semantic.ProjectionCache) projectionGroup {
	if g.wholeChoices == 0 {
		return g
	}
	for file, units := range g.units {
		for _, u := range units {
			if !cache.IsolatedFunction(model.Location{File: file, Line: int(u.First)}) {
				return projectionGroup{names: g.names, choices: g.wholeChoices}
			}
		}
	}
	return g
}

type projectionCounts struct{ choices, scoped, checked, reused, fallback uint64 }

func (g projectionGroup) analyzeWithCache(root string, loaded frontend.Result, config model.Config, original Result, cache *semantic.ProjectionCache, counts *projectionCounts) projectedSites {
	if g.assignments != nil && !flow.VerifyConditionalCoverage(loaded.Project, g.assignments, config.Debug) {
		return nil
	}
	var paths map[string]map[int]bool
	if g.files != nil {
		paths = make(map[string]map[int]bool, len(g.files))
		for file := range g.files {
			if g.units == nil {
				paths[file] = nil
				continue
			}
			functions := make(map[int]bool)
			for _, unit := range g.units[file] {
				functions[int(unit.First)] = true
			}
			paths[file] = functions
		}
	}
	choice := make(map[string]bool, len(g.names))
	var common projectedSites
	for i := range g.choices {
		if g.assignments != nil {
			choice = g.assignments[i]
		} else {
			for bit, name := range g.names {
				choice[name] = i&(1<<bit) != 0
			}
		}
		counts.choices++
		if paths != nil {
			counts.scoped++
		}
		candidate, ok := frontend.Reproject(loaded, choice)
		if !ok || !reflect.DeepEqual(candidate.Suppressions, loaded.Suppressions) || !flow.VerifyConditionalProjection(loaded.Project, candidate.Project, choice, config.Debug) {
			return nil
		}
		var prepared *model.SemanticResult
		if cache != nil {
			result, checked, reused, ok := cache.Analyze(candidate.Project)
			counts.checked += uint64(checked)
			counts.reused += uint64(reused)
			if ok {
				prepared = &result
			}
		}
		if prepared == nil {
			counts.fallback++
			for _, source := range candidate.Project.SourceView() {
				counts.checked += uint64(len(source.Functions))
			}
		}
		next, audit, err := analyzeLoadedPrepared(root, candidate, config, nil, true, paths, prepared)
		if err != nil || next.Files != original.Files || next.Functions != original.Functions || !auditReconciled(audit) {
			return nil
		}
		sites := indexProjection(next, audit, g)
		if i == 0 {
			common = sites
		} else {
			common.intersect(sites)
		}
	}
	return common
}

func auditReconciled(a AnalysisAudit) bool {
	for _, row := range a.ProofOutcomeSummary {
		if !row.Reconciled || !row.SemanticReconciled {
			return false
		}
	}
	return true
}

func analyzeConditionalProjections(root string, loaded frontend.Result, config model.Config, timer *stagemetrics.Collector, audited bool, selection ...AuditSelection) (Result, AnalysisAudit, error) {
	groups := projectionSchedule(loaded, config)
	if len(groups) == 0 {
		return analyzeLoaded(root, loaded, config, timer, audited, selection...)
	}
	withProofs := config
	withProofs.Proofs = true
	finishSemantic := timer.Begin("semantic")
	baseline := semantic.PrepareLoading(loaded.Project, withProofs).Analyze()
	finishSemantic()
	finishSeed := timer.Begin("projection-semantic-index")
	cache := semantic.NewProjectionCache(loaded.Project, withProofs, baseline)
	finishSeed()
	counts := &projectionCounts{}
	defer func() {
		if cache != nil {
			timer.Counter("projection_semantic_functions_indexed", uint64(cache.FunctionCount()))
		}
		timer.Counter("projection_choices", counts.choices)
		timer.Counter("projection_scoped_choices", counts.scoped)
		timer.Counter("projection_semantic_functions_reanalyzed", counts.checked)
		timer.Counter("projection_semantic_functions_reused", counts.reused)
		timer.Counter("projection_semantic_full_fallbacks", counts.fallback)
	}()
	original, originalAudit, err := analyzeLoadedPrepared(root, loaded, withProofs, timer, true, nil, &baseline)
	if err != nil {
		return Result{}, AnalysisAudit{}, err
	}
	sites := indexProjection(original, originalAudit, projectionGroup{})
	protected := make(map[model.Location]bool)
	changed := false
	if auditReconciled(originalAudit) {
		finishProjections := timer.Begin("projection-replay")
		for _, group := range groups {
			group = group.withDependencies(cache)
			common := group.analyzeWithCache(root, loaded, withProofs, original, cache, counts)
			if common == nil {
				continue
			}
			for at := range sites {
				if !group.includes(at.File, at.Line) {
					continue
				}
				if _, found := common[at]; !found && !protected[at] {
					delete(sites, at)
					changed = true
				}
			}
			for at, site := range common {
				if site != nil && group.units != nil {
					protected[at] = true
				}
				if site != nil && !reflect.DeepEqual(sites[at], site) {
					sites[at] = site
					changed = true
				}
			}
		}
		finishProjections()
	}
	result, audit := original, originalAudit
	if changed {
		locations := make([]model.Location, 0, len(sites))
		for at := range sites {
			locations = append(locations, at)
		}
		slices.SortFunc(locations, func(a, b model.Location) int {
			if a.File != b.File {
				return strings.Compare(a.File, b.File)
			}
			if a.Line != b.Line {
				return a.Line - b.Line
			}
			return a.Column - b.Column
		})
		result.Diagnostics = []Diagnostic{}
		audit = AnalysisAudit{}
		for _, at := range locations {
			site := sites[at]
			result.Diagnostics = append(result.Diagnostics, site.diagnostics...)
			audit.ERA200 = append(audit.ERA200, site.regions...)
			audit.Selectors = append(audit.Selectors, site.selectors...)
			audit.Suppressions = append(audit.Suppressions, site.suppressions...)
			audit.LineageSuppressions = append(audit.LineageSuppressions, site.lineage...)
			audit.ProofOutcomes = append(audit.ProofOutcomes, site.outcomes...)
		}
		result, audit.ProofOutcomeSummary = flow.PublishProjection(result, audit.ProofOutcomes)
	}
	result.Errors, result.Warnings, result.Infos = 0, 0, 0
	for i := range result.Diagnostics {
		switch result.Diagnostics[i].Severity {
		case Error:
			result.Errors++
		case Warn:
			result.Warnings++
		case Info:
			result.Infos++
		}
		if !config.Proofs {
			result.Diagnostics[i].Proof = nil
		}
	}
	if !audited {
		return result, AnalysisAudit{}, nil
	}
	if len(selection) != 0 {
		want := selection[0]
		if !want.ERA200 {
			audit.ERA200 = nil
		}
		if !want.Selectors {
			audit.Selectors = nil
		}
		if !want.Suppressions {
			audit.Suppressions = nil
		}
		if !want.LineageSuppressions {
			audit.LineageSuppressions = nil
		}
		if !want.ProofOutcomes {
			audit.ProofOutcomes = nil
		}
		if !want.ProofOutcomeSummary {
			audit.ProofOutcomeSummary = nil
		}
	}
	return result, audit, nil
}

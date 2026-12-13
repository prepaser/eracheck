package analysis

import "github.com/prepaser/eracheck/internal/model"

func filterConditionalCandidates(project model.Project, result *model.SemanticResult) {
	loadTimeReduction := project.LoaderFacts().Runtime.ReduceArgumentOnLoad == model.ArgumentReduction("YES")
	uncertain := map[model.Location]bool{}
	for _, source := range project.SourceView() {
		for _, line := range source.Lines {
			if line.ConditionalDepth != 0 || line.Ambiguous {
				uncertain[model.Location{File: source.Path, Line: int(line.Line), Column: 1}] = true
			}
		}
	}
	filterCandidatesAt(result, func(at model.Location) bool { return uncertain[lineLocation(at)] }, loadTimeReduction)
}

func filterUncertainScopeCandidates(uncertain map[model.Location]bool, result *model.SemanticResult) {
	if len(uncertain) == 0 {
		return
	}
	filterCandidatesAt(result, func(at model.Location) bool { return uncertain[lineLocation(at)] }, false)
}

func filterCandidatesAt(result *model.SemanticResult, uncertain func(at model.Location) bool, preserveLoadTimeReduction bool) {
	keep := result.Candidates[:0]
	for _, candidate := range result.Candidates {
		if !uncertain(candidate.At) {
			keep = append(keep, candidate)
		}
	}
	result.Candidates = keep
	checks := result.RuntimeChecks[:0]
	for _, check := range result.RuntimeChecks {
		if preserveLoadTimeReduction && check.Candidate.Code == "ERA146" || !uncertain(check.Candidate.At) {
			checks = append(checks, check)
		}
	}
	result.RuntimeChecks = checks
}

func lineLocation(at model.Location) model.Location {
	at.Column = 1
	return at
}

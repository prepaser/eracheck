package frontend

import (
	"slices"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

type projectionContext struct {
	request                      Request
	candidateStart, candidateEnd int
}

func projectionRaws(loaded Result) ([]proofsource.ConditionalFile, bool) {
	if loaded.projection == nil || loaded.projection.request.continuationReplacementAmbiguous || loaded.projection.request.Defines != nil || loaded.projection.request.renameAmbiguous || !loaded.Project.SourcesComplete() || loaded.Project.SourceSetAmbiguous() {
		return nil, false
	}
	for _, value := range loaded.projection.request.Rename.Entries {
		if strings.ContainsAny(value, "\r\n") {
			return nil, false
		}
	}
	sources := loaded.Project.SourceView()
	request := loaded.projection.request
	if len(request.Rename.Entries) == 0 && !slices.ContainsFunc(sources, func(file model.SourceFile) bool { return strings.Contains(file.Text, "[IF") }) {
		return nil, false
	}
	raws := make([]proofsource.ConditionalFile, 0, len(sources))
	for _, source := range loaded.Project.SourceView() {
		if source.DecodingAmbiguous || source.SourceSetAmbiguous || source.LoaderEffectsOpaque || len(source.DecodingUncertainLines) != 0 {
			return nil, false
		}
		raws = append(raws, proofsource.NewConditionalFile(request.Rename.Apply(source.Text), request.Runtime.FullWidthSpaceEnabled()))
	}
	return raws, true
}

func ProjectionNames(loaded Result) ([]string, bool) {
	raws, ok := projectionRaws(loaded)
	if !ok {
		return nil, false
	}
	return proofsource.ConditionalNames(raws)
}

func ProjectionGroups(loaded Result) ([][]string, bool) {
	raws, ok := projectionRaws(loaded)
	if !ok {
		return nil, false
	}
	return proofsource.ConditionalGroups(raws)
}

func ProjectionAssumptions(loaded Result, limit int) ([]map[string]bool, bool) {
	raws, ok := projectionRaws(loaded)
	if !ok {
		return nil, false
	}
	return proofsource.ConditionalAssumptions(raws, limit)
}

func Reproject(loaded Result, assumptions map[string]bool) (Result, bool) {
	if loaded.projection == nil {
		return Result{}, false
	}
	if result, ok := reprojectFiles(loaded, assumptions); ok {
		return result, true
	}
	context := loaded.projection
	request := context.request
	request.assumptions = assumptions
	request.CaptureProjections = false
	sources := slices.Clone(loaded.Project.SourceView())
	project := loaded.Project.WithFrontend(sources, nil)
	base := make([]model.DiagnosticCandidate, 0, len(loaded.Candidates)-(context.candidateEnd-context.candidateStart))
	base = append(base, loaded.Candidates[:context.candidateStart]...)
	base = append(base, loaded.Candidates[context.candidateEnd:]...)
	project, candidates, suppressions := preprocessProjectWithSuppressions(project, request, base)
	loaded.Project, loaded.Candidates, loaded.Suppressions = project, candidates, suppressions
	loaded.projection = nil
	return loaded, true
}

func reprojectFiles(loaded Result, assumptions map[string]bool) (Result, bool) {
	context := loaded.projection
	request := context.request
	if len(assumptions) == 0 || len(request.Rename.Entries) != 0 || request.renameAmbiguous || request.syntaxPolicyAmbiguous || request.continuationReplacementAmbiguous || len(request.incompleteHeaders) != 0 || len(loaded.Project.MacroView()) != 0 || !loaded.Project.SourcesComplete() || loaded.Project.SourceSetAmbiguous() {
		return Result{}, false
	}
	sources := slices.Clone(loaded.Project.SourceView())
	if len(sources) == 0 {
		return Result{}, false
	}
	selected := make(map[string]bool)
	paths := make(map[string]bool, len(sources))
	raws := make([]proofsource.ConditionalFile, 0, len(sources))
	for i, source := range sources {
		if source.ID != model.FileID(i+1) || source.IR != sources[0].IR {
			return Result{}, false
		}
		if source.DecodingAmbiguous || source.SourceSetAmbiguous || source.LoaderEffectsOpaque || len(source.DecodingUncertainLines) != 0 {
			return Result{}, false
		}
		upper := strings.ToUpper(source.Text)
		if strings.Contains(upper, "#DEFINE") || strings.Contains(upper, "#UNDEF") {
			return Result{}, false
		}
		raws = append(raws, proofsource.NewConditionalFile(source.Text, request.Runtime.FullWidthSpaceEnabled()))
		paths[source.Path] = true
		if names, ok := proofsource.ConditionalNames(raws[i : i+1]); ok {
			for _, name := range names {
				if _, exists := assumptions[name]; exists {
					selected[source.Path] = true
				}
			}
		}
	}
	if _, ok := proofsource.ConditionalNames(raws); !ok {
		return Result{}, false
	}
	if len(selected) == 0 || len(selected) == len(sources) {
		return Result{}, false
	}
	for _, candidate := range loaded.Candidates[context.candidateStart:context.candidateEnd] {
		if !paths[candidate.At.File] {
			return Result{}, false
		}
	}
	for _, suppressed := range loaded.Suppressions {
		if !paths[suppressed.File] {
			return Result{}, false
		}
	}
	builder := model.ForkIRBuilder(sources[0].IR)
	if builder == nil {
		return Result{}, false
	}
	request.assumptions = assumptions
	request.CaptureProjections = false
	candidates := append([]model.DiagnosticCandidate(nil), loaded.Candidates[:context.candidateStart]...)
	suppressed := make([]model.SuppressionAuditRecord, 0)
	for i := range sources {
		source := &sources[i]
		if selected[source.Path] {
			var issues []model.DiagnosticCandidate
			var issuesSuppressed []model.SuppressionAuditRecord
			var counts preprocessCounts
			source.Lines, source.Functions, source.Targets, issues, issuesSuppressed, source.GuardRegions = preprocessSource(*source, source.Text, map[string]string{}, map[string]bool{}, builder, request, nil, map[string][]macroAtom{}, &counts)
			source.RuntimeSettingSites, source.PreprocessingSites = counts.runtime, counts.preprocessing
			candidates = append(candidates, issues...)
			suppressed = append(suppressed, issuesSuppressed...)
		} else {
			for _, candidate := range loaded.Candidates[context.candidateStart:context.candidateEnd] {
				if candidate.At.File == source.Path {
					candidates = append(candidates, candidate)
				}
			}
			for _, record := range loaded.Suppressions {
				if record.File == source.Path {
					suppressed = append(suppressed, record)
				}
			}
		}
	}
	candidates = append(candidates, loaded.Candidates[context.candidateEnd:]...)
	reader := builder.Reader()
	for i := range sources {
		sources[i].IR = reader
	}
	loaded.Project = loaded.Project.WithFrontend(sources, map[string]string{})
	loaded.Candidates, loaded.Suppressions, loaded.projection = candidates, suppressed, nil
	return loaded, true
}

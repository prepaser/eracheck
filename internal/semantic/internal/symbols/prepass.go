package symbols

import (
	"path/filepath"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

func UncertainFunctionName(line model.SourceLine, statement model.Statement) bool {
	return line.FunctionNameAmbiguous && statement.Kind == model.StatementFunction
}

// DeclaredFunctionNames collects function definitions before semantic
// traversal. Unknown function-name policy publishes both spellings so a
// later resolution cannot accidentally treat a definition as absent.
func DeclaredFunctionNames(project model.Project, policy Policy) map[string]struct{} {
	declared := make(map[string]struct{})
	for _, source := range project.SourceView() {
		for _, line := range source.Lines {
			if !line.Analyze || line.Statement == 0 {
				continue
			}
			statement := source.StatementAt(line.Statement)
			if statement.Kind != model.StatementFunction {
				continue
			}
			for _, possible := range source.DecodingFunctionNames[line.Line] {
				name, known := policy.FunctionDefinition(possible)
				declared[name] = struct{}{}
				declared[policy.Function(possible)] = struct{}{}
				if !known {
					declared[strings.ToUpper(name)] = struct{}{}
				}
			}
			name, known := policy.FunctionDefinition(statement.Name)
			declared[name] = struct{}{}
			if !known {
				declared[strings.ToUpper(name)] = struct{}{}
			}
		}
	}
	return declared
}

type selectedFunction struct {
	path    string
	line    uint32
	certain bool
}

func ValidatedLazyProviders(project model.Project, policy Policy) map[string]model.Location {
	lazy := project.LoaderFacts().Lazy
	if len(lazy.Providers) == 0 {
		return nil
	}
	verified := make(map[string]model.Location)
	seen := make(map[string]bool)
	for _, source := range project.SourceView() {
		if strings.EqualFold(filepath.Ext(source.Path), ".erh") {
			continue
		}
		path := model.NormalizeLazyPath("", source.Path)
		for _, line := range source.Lines {
			if !line.Analyze || line.Statement == 0 {
				continue
			}
			statement := source.StatementAt(line.Statement)
			if statement.Kind != model.StatementFunction {
				continue
			}
			name, known := policy.FunctionDefinition(statement.Name)
			if provider, ok := lazy.Providers[name]; known && ok && provider.Path == path {
				if seen[name] {
					continue
				}
				seen[name] = true
				record, ok := source.IR.Statement(line.Statement)
				if ok && !line.Ambiguous && line.ConditionalDepth == 0 && record.Flags&(model.StatementSyntaxInvalid|model.StatementFlowInvalid|model.StatementUncertainOperands) == 0 {
					verified[name] = model.Location{File: source.Path, Line: int(line.Line), Column: 1}
				}
			}
		}
	}
	return verified
}

func ResolveLazyProvider(lazy model.LazyManifest, verified map[string]model.Location, name, first, second string) (string, bool) {
	if _, known := verified[name]; !known {
		return "", false
	}
	if provider, ok := lazy.Resolve(name, first, second); ok {
		return provider, true
	}
	provider, ok := lazy.Providers[name]
	if !ok {
		return "", false
	}
	first, second = model.NormalizeLazyPath("", first), model.NormalizeLazyPath("", second)
	return provider.Path, model.WithinLazyRoot(first, lazy.Roots) && model.WithinLazyRoot(second, lazy.Roots)
}

// FinalFunctionAmbiguity reproduces lazy-provider selection before the main
// pass. Event functions are excluded because duplicate event definitions are
// handled by their own modifier rules.
func FinalFunctionAmbiguity(project model.Project, policy Policy, verified map[string]model.Location) map[string]bool {
	selected := map[string]selectedFunction{}
	ambiguous := map[string]bool{}
	loader := project.LoaderFacts()
	lazy := loader.Lazy
	for _, source := range project.SourceView() {
		for _, line := range source.Lines {
			if !line.Analyze || line.Statement == 0 {
				continue
			}
			statement := source.StatementAt(line.Statement)
			if statement.Kind != model.StatementFunction {
				continue
			}
			name := policy.FunctionDefinitionOrFunction(statement.Name)
			if !policy.FunctionDefinitionKnown(statement.Name) {
				ambiguous[name] = true
				ambiguous[strings.ToUpper(name)] = true
				keys, _ := policy.NameVariants(model.NameVariables, statement.Name)
				for _, key := range keys {
					ambiguous[key] = true
				}
			}
			if !policy.EventFunctionKnown(statement.Name) || policy.EventFunction(statement.Name) {
				continue
			}
			old, exists := selected[name]
			if !exists {
				selected[name] = selectedFunction{path: source.Path, line: line.Line, certain: !line.Ambiguous && line.ConditionalDepth == 0}
				continue
			}
			provider, resolved := ResolveLazyProvider(lazy, verified, name, old.path, source.Path)
			oldPath, newPath := model.NormalizeLazyPath("", old.path), model.NormalizeLazyPath("", source.Path)
			sameFile := oldPath == newPath
			if resolved && (provider == oldPath && !old.certain ||
				provider == newPath && (line.Ambiguous || line.ConditionalDepth != 0)) {
				resolved = false
			}
			if resolved && sameFile && (!old.certain || line.Ambiguous || line.ConditionalDepth != 0 ||
				old.line >= line.Line || loader.RepeatedSources[source.Path] > 1) {
				resolved = false
			}
			if resolved && !sameFile && provider == newPath {
				selected[name] = selectedFunction{path: source.Path, line: line.Line, certain: !line.Ambiguous && line.ConditionalDepth == 0}
				delete(ambiguous, name)
			} else if !resolved {
				ambiguous[name] = true
			}
		}
	}
	return ambiguous
}

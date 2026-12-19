package analysis

import (
	"path/filepath"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

type globalDeclarationAttempt struct {
	source    model.SourceFile
	line      model.SourceLine
	record    model.StatementRecord
	statement model.Statement
	at        model.Location
}

type globalAttemptStatus uint8

const (
	globalAccepted globalAttemptStatus = iota
	globalRetry
	globalRejected
	globalUnknown
)

func (a *projectAnalyzer) queueGlobalDeclaration(source model.SourceFile, line model.SourceLine, record model.StatementRecord, statement model.Statement, at model.Location) {
	a.globalQueue = append(a.globalQueue, globalDeclarationAttempt{source, line, record, statement, at})
}

type LoadingResult struct {
	project  model.Project
	analyzer *projectAnalyzer
	done     bool
}

func isHeader(source model.SourceFile) bool {
	return strings.EqualFold(filepath.Ext(source.Path), ".erh")
}

func PrepareLoading(project model.Project, config model.Config) *LoadingResult {
	a := newProjectAnalyzer(project, config)
	a.result.Assignments = new(model.AssignmentBindings)
	project = project.WithAssignments(a.result.Assignments)
	a.initial.SetLoaderRuntime(config.Engine, a.loader.Runtime.SPCharacters)
	a.initial.SetLoaderVariableSizeFacts(a.loader.VariableSizeFacts)
	a.prepareUserTableBinding()
	a.deferGlobals = true
	for _, source := range project.SourceView() {
		if isHeader(source) {
			a.file(source)
		}
	}
	a.deferGlobals = false
	a.applyUncertainSourceDeclarations()
	a.loadGlobals()
	return &LoadingResult{project: project, analyzer: a}
}

func (loading *LoadingResult) TableCandidates() []model.DiagnosticCandidate {
	return loading.analyzer.userTableCandidates()
}

func (a *projectAnalyzer) loadGlobals() {
	ranks := map[string]uint8{}
	ambiguousDuplicates := map[string]bool{}
	headerFiles := map[string]bool{}
	for _, entry := range a.globalQueue {
		headerFiles[entry.source.Path] = true
	}
	headerOrderAmbiguous := len(headerFiles) > 1 && !knownHeaderOrder(headerFiles, a.loader.Runtime.SortWithFilename)
	if headerOrderAmbiguous {
		firstFile := map[string]string{}
		for _, entry := range a.globalQueue {
			d, ok := readDeclaration(entry.source.IR, entry.record)
			if !ok || d.Name == "" || !d.Ambiguous && !entry.line.Ambiguous && (d.Has(model.DeclarationRef) || d.DimensionCount > 3) {
				continue
			}
			name := a.names.Variable(d.Name)
			if first, exists := firstFile[name]; exists && first != entry.source.Path {
				ambiguousDuplicates[name] = true
			} else if !exists {
				firstFile[name] = entry.source.Path
			}
		}
	}
	incomplete := a.uncertainLoaderOpaque || !a.sourceContentsComplete
	for _, entry := range a.globalQueue {
		declaration, ok := readDeclaration(entry.source.IR, entry.record)
		if !ok {
			incomplete = true
			continue
		}
		rank := declaration.DimensionCount
		if rank == 0 {
			rank = 1
		}
		if declaration.Ambiguous || entry.line.Ambiguous || entry.line.ConditionalDepth != 0 {
			ranks[declaration.Name] |= 7
			head := entry.statement.Text
			if i := strings.IndexAny(head, ",="); i >= 0 {
				head = head[:i]
			}
			for _, field := range strings.Fields(head) {
				if !strings.HasPrefix(field, "#") {
					ranks[field] |= 7
				}
			}
		} else if !declaration.Has(model.DeclarationRef) && rank <= 3 {
			ranks[declaration.Name] |= 1 << (rank - 1)
		}
	}
	for _, name := range a.uncertainLoaderGlobals {
		ranks[name] |= 7
	}
	a.setPossibleUserTableNames(ranks, incomplete)
	unresolved := map[string]uint8{}
	for _, name := range a.uncertainLoaderGlobals {
		unresolved[name] |= 7
	}
	var uncertainExpressions []string
	collect := func(declaration model.DeclarationSyntax) {
		if !LoadingMayMutate(declaration) {
			return
		}
		add := func(source string) bool {
			if strings.TrimSpace(source) != "" {
				uncertainExpressions = append(uncertainExpressions, source)
			}
			return true
		}
		declaration.EachDimension(add)
		declaration.EachInitializer(add)
	}
	for _, header := range a.uncertainLoaderHeaders {
		for _, parameter := range header.Header.Parameters {
			collect(model.DeclarationSyntax{HasInitializer: true, InitializerSource: parameter.Default, InitializerCount: 1})
		}
	}
	widen := func() {
		if !a.uncertainLoaderOpaque && len(uncertainExpressions) == 0 {
			return
		}
		a.constants = a.initialCompiletimeConstants(a.constants)
		if a.uncertainLoaderOpaque {
			a.initial.WidenLoaderState(a.constants)
			a.initial.WidenLoaderState(a.globalConstants)
			return
		}
		for _, source := range uncertainExpressions {
			a.initial.WidenLoaderExpression("", source, a.constants)
			a.initial.WidenLoaderExpression("", source, a.globalConstants)
		}
	}
	orderKnown := !headerOrderAmbiguous && !incomplete && !a.uncertainLoaderOpaque && len(uncertainExpressions) == 0
	bindingOrderKnown := orderKnown
	widen()
	if !orderKnown {
		a.initial.MarkLoaderResourcesOrderUnknown()
	}
	queue := a.globalQueue
	final := false
	for len(queue) > 0 {
		next := make([]globalDeclarationAttempt, 0, len(queue))
		for _, entry := range queue {
			if d, ok := readDeclaration(entry.source.IR, entry.record); ok && ambiguousDuplicates[a.names.Variable(d.Name)] {
				entry.line.Ambiguous = true
			}
			switch a.attemptGlobalDeclaration(entry, final, orderKnown, bindingOrderKnown) {
			case globalRetry:
				if !final {
					next = append(next, entry)
				} else {
					if d, ok := readDeclaration(entry.source.IR, entry.record); ok {
						unresolved[d.Name] |= ranks[d.Name]
						a.markPossibleUserTables(d.Name)
					}
				}
			case globalUnknown:
				if d, ok := readDeclaration(entry.source.IR, entry.record); ok {
					unresolved[d.Name] |= ranks[d.Name]
					a.markPossibleUserTables(d.Name)
					collect(d)
					if LoadingMayMutate(d) {
						a.initial.MarkLoaderResourcesOrderUnknown()
					}
				}
				bindingOrderKnown = false
			}
		}
		if len(next) == len(queue) {
			final = true
		}
		queue = next
	}
	widen()
	a.globalQueue = nil
	a.finishUserTableBinding(unresolved, incomplete)
}

func knownHeaderOrder(files map[string]bool, sort model.TriState) bool {
	if sort != model.TriEnabled {
		return false
	}
	parent := ""
	seen := map[string]bool{}
	for path := range files {
		dir := filepath.Dir(path)
		if parent != "" && dir != parent {
			return false
		}
		parent = dir
		name := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
		if name == "" || seen[name] {
			return false
		}
		seen[name] = true
		for _, r := range name {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
				return false
			}
		}
	}
	return true
}

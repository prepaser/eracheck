package semantic

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/analysis"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

// ProjectionCache belongs to one loaded project. Each choice starts from the
// same baseline, never from the result of a previous choice.
type ProjectionCache struct {
	project  model.Project
	config   model.Config
	baseline model.SemanticResult
	names    symbols.Policy
	loader   [32]byte
	macros   map[string]string
	files    map[string]int
	units    []projectionUnit
	owners   [][]int
	callers  map[string][]int
	readers  map[string][]int
	derived  map[string][]string
	opaque   bool
}

type projectionUnit struct {
	file, ordinal, start, body, end int
	name                            string
	locals                          map[string]bool
	replay, indirect                bool
}

func NewProjectionCache(project model.Project, config model.Config, baseline model.SemanticResult) *ProjectionCache {
	if !projectionSourcesKnown(project) {
		return nil
	}
	config.Exclude = slices.Clone(config.Exclude)
	config.Defines = maps.Clone(config.Defines)
	config.Builtins = maps.Clone(config.Builtins)
	c := &ProjectionCache{
		project: project, config: config, baseline: baseline,
		names:  symbols.NewPolicy(project.LoaderFacts().Runtime),
		loader: projectionLoaderDigest(project.LoaderFacts()), macros: maps.Clone(project.MacroView()), files: make(map[string]int),
		callers: make(map[string][]int), readers: make(map[string][]int), derived: make(map[string][]string),
	}
	if !c.index() || len(c.units) == 0 {
		return nil
	}
	// Flow updates suppression and reachability on the checks it consumes.
	c.baseline.RuntimeChecks = slices.Clone(baseline.RuntimeChecks)
	return c
}

func projectionSourcesKnown(p model.Project) bool {
	if !p.SourcesComplete() || p.SourceSetAmbiguous() {
		return false
	}
	for _, s := range p.SourceView() {
		if s.DecodingAmbiguous || s.SourceSetAmbiguous || s.LoaderEffectsOpaque || len(s.DecodingUncertainLines) != 0 {
			return false
		}
	}
	return true
}

func projectionLoaderDigest(loader model.LoaderFacts) [32]byte {
	return sha256.Sum256([]byte(fmt.Sprintf("%#v", loader)))
}

func (c *ProjectionCache) FunctionCount() int { return len(c.units) }

// IsolatedFunction checks callers outside the local independence proof.
func (c *ProjectionCache) IsolatedFunction(header model.Location) bool {
	if c == nil || c.opaque || len(c.baseline.Forms) != 0 || len(c.baseline.EventCalls) != 0 {
		return false
	}
	i := c.owner(header)
	if i < 0 {
		return false
	}
	u := c.units[i]
	return !u.replay && len(c.callers[u.name]) == 0 && int(c.project.SourceView()[u.file].Lines[u.start].Line) == header.Line
}

func (c *ProjectionCache) owner(at model.Location) int {
	f, ok := c.files[at.File]
	if !ok || at.Line <= 0 || at.Line >= len(c.owners[f]) {
		return -1
	}
	return c.owners[f][at.Line] - 1
}

func (c *ProjectionCache) index() bool {
	for f, s := range c.project.SourceView() {
		c.files[s.Path] = f
		size := 0
		if len(s.Lines) > 0 {
			size = int(s.Lines[len(s.Lines)-1].Line)
		}
		owners := make([]int, size+1)
		c.owners = append(c.owners, owners)
		if strings.HasSuffix(strings.ToUpper(s.Path), ".ERH") {
			continue
		}
		next, active := 0, -1
		for i, line := range s.Lines {
			if int(line.Line) > size {
				return false
			}
			if next < len(s.Functions) && s.Functions[next].Header == line.Statement {
				fn := s.Functions[next]
				next++
				if active >= 0 {
					c.units[active].end = i
				}
				active = len(c.units)
				name := c.names.FunctionDefinitionOrFunction(s.IR.Symbol(fn.Name))
				c.callers[name] = nil
				c.units = append(c.units, projectionUnit{
					file: f, ordinal: next - 1, start: i, body: i + 1, end: len(s.Lines),
					name: name, replay: line.Ambiguous || line.ConditionalDepth != 0,
				})
			}
			if active < 0 {
				continue
			}
			owners[line.Line] = active + 1
			u := &c.units[active]
			if i == u.start {
				continue
			}
			r := s.IR.StatementRef(line.Statement)
			if r != nil && r.Kind == model.StatementDirective && strings.HasPrefix(s.IR.Symbol(r.Command), "#") {
				if i != u.body || line.Ambiguous || line.ConditionalDepth != 0 {
					u.replay = true
				}
				u.body = i + 1
			}
		}
		if next != len(s.Functions) {
			return false
		}
	}
	c.indexDeclarations()
	for _, v := range c.baseline.Variables {
		if i := c.owner(v.At); i >= 0 && v.Scope == model.VariableLocal && v.TypeKnown && !v.Ref && !v.Constant && !v.String && !v.Character && len(v.Dimensions) == 1 && v.Dimensions[0] == 1 && v.Count == 1 {
			u := &c.units[i]
			if u.locals == nil {
				u.locals = make(map[string]bool)
			}
			u.locals[c.names.Variable(v.Name)] = true
		}
	}
	for _, fn := range c.baseline.Functions {
		if i := c.owner(fn.At); i >= 0 && (!fn.Definite || fn.Duplicate || fn.Ambiguous) {
			c.units[i].replay = true
		}
	}
	for _, v := range c.baseline.Calls {
		c.addCaller(v.At, v.Target)
	}
	for _, v := range c.baseline.Expressions {
		c.addCaller(v.At, v.Target)
	}
	for _, v := range c.baseline.EventCalls {
		c.addCaller(v.At, v.Target)
	}
	for _, v := range c.baseline.RuntimeChecks {
		if v.ConstructionOperand.Owned() {
			c.replayAt(v.Candidate.At)
		}
	}
	for _, v := range c.baseline.Forms {
		if i := c.owner(v.At); i >= 0 {
			c.units[i].indirect = true
		}
	}
	return true
}

func (c *ProjectionCache) replayAt(at model.Location) {
	if i := c.owner(at); i >= 0 {
		c.units[i].replay = true
	}
}

func (c *ProjectionCache) addCaller(at model.Location, target string) {
	if i := c.owner(at); i >= 0 {
		name := c.names.Function(target)
		if callers, declared := c.callers[name]; declared {
			c.callers[name] = append(callers, i)
		}
	}
}

type projectionPlan struct {
	projectionBindings
	dirty        []bool
	declarations bool
	statements   map[model.StatementID]model.StatementID
	changed      map[string]bool
}

// Analyze reports the numbers of rechecked and reused function bodies.
func (c *ProjectionCache) Analyze(project model.Project) (model.SemanticResult, int, int, bool) {
	if !projectionSourcesKnown(project) || c.loader != projectionLoaderDigest(project.LoaderFacts()) || !maps.Equal(c.macros, project.MacroView()) || len(c.project.SourceView()) != len(project.SourceView()) {
		return model.SemanticResult{}, 0, 0, false
	}
	p := projectionPlan{dirty: make([]bool, len(c.units)), statements: make(map[model.StatementID]model.StatementID), changed: make(map[string]bool)}
	for f, s := range project.SourceView() {
		if !c.compare(&p, f, s) {
			return model.SemanticResult{}, 0, 0, false
		}
	}
	if len(p.changed) == 0 && !slices.Contains(p.dirty, true) {
		if result, ok := c.rebind(&p, project); ok {
			return result, 0, len(c.units), true
		}
	}
	if p.declarations && c.opaque {
		return model.SemanticResult{}, 0, 0, false
	}
	if p.declarations {
		for i, u := range c.units {
			p.dirty[i] = p.dirty[i] || u.indirect
		}
	}
	c.invalidate(&p)
	checked := 0
	for i, u := range c.units {
		p.dirty[i] = p.dirty[i] || u.replay
		if p.dirty[i] {
			checked++
		}
	}
	if checked == len(c.units) {
		return model.SemanticResult{}, 0, 0, false
	}
	// Resolve declarations and defaults in their original project and load order.
	// Only the body traversal omits functions with reusable command results.
	selected := c.selectBodies(project, p.dirty)
	result := analysis.PrepareLoading(project, c.config).AnalyzeBodies(selected)
	if !c.merge(&p, project, &result) {
		return model.SemanticResult{}, checked, 0, false
	}
	return result, checked, len(c.units) - checked, true
}

// Header declarations can refer to other declarations. Only build their
// reverse index if a conditional declaration can actually change.
func (c *ProjectionCache) indexDeclarations() {
	globalChanges := false
	for f, source := range c.project.SourceView() {
		for _, line := range source.Lines {
			d, ok := projectionDeclaration(source, line)
			if !ok {
				continue
			}
			if !c.opaque && analysis.LoadingMayMutate(d) {
				c.opaque = true
			}
			if c.owners[f][line.Line] == 0 || d.Has(model.DeclarationGlobal) || d.Has(model.DeclarationCharaData) {
				c.readers[c.names.Variable(d.Name)] = nil
				globalChanges = globalChanges || line.ConditionalDepth != 0 || line.Ambiguous
			}
		}
	}
	for f, source := range c.project.SourceView() {
		for _, line := range source.Lines {
			r := source.IR.StatementRef(line.Statement)
			if r == nil {
				continue
			}
			owner := c.owners[f][line.Line] - 1
			text := source.IR.Text(r.Text)
			if !globalChanges && !strings.Contains(text, "@") {
				continue
			}
			d, decl := projectionDeclaration(source, line)
			cursor := model.NewSyntaxCursor(text)
			qualified := false
			for token, ok := cursor.Next(); ok; token, ok = cursor.Next() {
				if token.Kind == model.TokenWord {
					if qualified && owner >= 0 {
						c.addCaller(model.Location{File: source.Path, Line: int(line.Line)}, token.Text)
					}
					if globalChanges {
						key := c.names.Variable(token.Text)
						readers, tracked := c.readers[key]
						if !tracked {
							qualified = false
							continue
						}
						if owner >= 0 {
							if len(readers) == 0 || readers[len(readers)-1] != owner {
								c.readers[key] = append(readers, owner)
							}
						} else if decl {
							c.derived[key] = append(c.derived[key], c.names.Variable(d.Name))
						}
					}
				}
				if token.Kind == model.TokenString && owner >= 0 && (globalChanges || strings.Contains(token.Text, "@")) {
					c.units[owner].indirect = true
				}
				qualified = token.Text == "@" && token.Byte != 0
			}
		}
	}
}

func projectionDeclaration(source model.SourceFile, line model.SourceLine) (model.DeclarationSyntax, bool) {
	r := source.IR.StatementRef(line.Statement)
	if r == nil || r.Kind != model.StatementDirective {
		return model.DeclarationSyntax{}, false
	}
	detail, _ := source.IR.StatementDetail(r.Detail)
	return source.IR.Declaration(detail.Declaration)
}

package semantic

import (
	"maps"
	"slices"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/analysis"
)

func (c *ProjectionCache) compare(p *projectionPlan, f int, s model.SourceFile) bool {
	old := c.project.SourceView()[f]
	if s.ID != old.ID || s.Path != old.Path || s.Text != old.Text || s.Encoding != old.Encoding || len(s.Lines) != len(old.Lines) || len(s.Functions) != len(old.Functions) {
		return false
	}
	if len(s.Lines) == 0 {
		return true
	}
	if &s.Lines[0] == &old.Lines[0] && s.IR.Retains(old.IR) {
		return true
	}
	for i, l := range old.Lines {
		r := s.Lines[i]
		if l.Line != r.Line || l.EndLine != r.EndLine || (l.Statement == 0) != (r.Statement == 0) {
			return false
		}
		if l.Statement != r.Statement {
			p.statements[l.Statement] = r.Statement
		}
	}
	for i, fn := range old.Functions {
		next := s.Functions[i]
		if p.id(fn.Header) != next.Header || old.IR.Symbol(fn.Name) != s.IR.Symbol(next.Name) {
			return false
		}
	}
	var physical []string
	for i, l := range old.Lines {
		r := s.Lines[i]
		a, b := old.IR.StatementRef(l.Statement), s.IR.StatementRef(r.Statement)
		if (a == nil) != (b == nil) {
			return false
		}
		if a == nil {
			continue
		}
		left, right := l, r
		left.Statement, right.Statement = 0, 0
		left.TextRef, right.TextRef = model.TextRef{}, model.TextRef{}
		lb, rb := a.Block, b.Block
		lb.Pair = p.id(lb.Pair)
		same := old.StatementAt(l.Statement) == s.StatementAt(r.Statement) && old.IR.Symbol(a.Target) == s.IR.Symbol(b.Target)
		if !same && !r.Analyze && a.Kind == model.StatementCommand && b.Kind == model.StatementCommand && len(c.macros) > 0 {
			if owner := c.owners[f][l.Line] - 1; owner >= 0 {
				p.dirty[owner] = true
				continue
			}
		}
		if !same {
			return false
		}
		if !p.details(old.IR, a.Detail, s.IR, b.Detail) {
			return false
		}
		if left == right && a.Flags == b.Flags && lb == rb {
			continue
		}
		if physical == nil {
			physical = strings.Split(old.Text, "\n")
		}
		owner := c.owners[f][l.Line] - 1
		if a.Kind == model.StatementFunction {
			return false
		}
		if a.Kind == model.StatementDirective && strings.HasPrefix(old.IR.Symbol(a.Command), "#") {
			p.declarations = true
			decl, ok := projectionDeclaration(old, l)
			if !ok || decl.Name == "" || decl.Command != "#DIM" && decl.Command != "#DIMS" || analysis.LoadingMayMutate(decl) {
				return false
			}
			if owner < 0 || decl.Has(model.DeclarationGlobal) || decl.Has(model.DeclarationCharaData) {
				if l.ConditionalDepth == 0 && !l.Ambiguous {
					return false
				}
				p.changed[c.names.Variable(decl.Name)] = true
			}
			if owner >= 0 {
				p.dirty[owner] = true
			}
			continue
		}
		if projectionInertLine(old, a, b, r, physical) {
			if a.Target == 0 {
				continue
			}
			if owner >= 0 && c.units[owner].locals[c.names.Variable(old.IR.Symbol(a.Target))] && !c.units[owner].replay {
				continue
			}
		}
		if owner < 0 {
			return false
		}
		p.dirty[owner] = true
	}
	return true
}

func (p *projectionPlan) id(id model.StatementID) model.StatementID {
	if next, ok := p.statements[id]; ok {
		return next
	}
	return id
}

func (c *ProjectionCache) invalidate(p *projectionPlan) {
	pending := slices.Collect(maps.Keys(p.changed))
	for len(pending) > 0 {
		name := pending[0]
		pending = pending[1:]
		for _, dependent := range c.derived[name] {
			if !p.changed[dependent] {
				p.changed[dependent] = true
				pending = append(pending, dependent)
			}
		}
		for _, i := range c.readers[name] {
			p.dirty[i] = true
		}
	}
	var queue []int
	for i, dirty := range p.dirty {
		if dirty {
			queue = append(queue, i)
		}
	}
	for len(queue) > 0 {
		u := c.units[queue[0]]
		queue = queue[1:]
		for _, caller := range c.callers[u.name] {
			if !p.dirty[caller] {
				p.dirty[caller] = true
				queue = append(queue, caller)
			}
		}
	}
}

// Keep declaration order and the original function ranges. Only command
// bodies are elided, so initializers and formal defaults see all symbols.
func (c *ProjectionCache) selectBodies(project model.Project, dirty []bool) model.Project {
	files := slices.Clone(project.SourceView())
	cursor := 0
	for f := range files {
		source := &files[f]
		var lines []model.SourceLine
		start := 0
		for cursor < len(c.units) && c.units[cursor].file == f {
			i := cursor
			cursor++
			u := c.units[i]
			if dirty[i] {
				continue
			}
			lines = append(lines, source.Lines[start:u.body]...)
			start = u.end
		}
		if start > 0 {
			source.Lines = append(lines, source.Lines[start:]...)
		}
	}
	return project.WithFrontend(files, project.MacroView())
}

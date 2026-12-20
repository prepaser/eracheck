package semantic

import (
	"slices"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/analysis"
)

func (p *projectionPlan) args(r model.OperandRange) model.OperandRange {
	if next, ok := p.operands[r]; ok {
		return next
	}
	// A trailing omitted argument can be trimmed by the method checker.
	full := r
	full.Count++
	if next, ok := p.operands[full]; ok {
		r.Start = next.Start
	}
	return r
}

func (p *projectionPlan) call(v model.CallReference) model.CallReference {
	v.Operands = p.args(v.Operands)
	return v
}

func (p *projectionPlan) expression(v model.ExpressionReference) model.ExpressionReference {
	v.Statement = p.id(v.Statement)
	v.Operands = p.args(v.Operands)
	if text, ok := p.text[v.CallText]; ok {
		v.CallText = text
	}
	return v
}

func (c *ProjectionCache) rebind(p *projectionPlan, project model.Project) (model.SemanticResult, bool) {
	r := c.baseline
	r.Assignments = new(model.AssignmentBindings)
	for _, binding := range c.baseline.Assignments.ByDetail {
		r.Assignments.Bind(project.SourceView()[0].IR, p.id(binding.Statement), binding.Mode)
	}
	r.Functions = slices.Clone(r.Functions)
	for i, fn := range r.Functions {
		owner := c.owner(fn.At)
		if owner < 0 {
			return model.SemanticResult{}, false
		}
		u := c.units[owner]
		f := c.project.SourceView()[u.file]
		j := u.ordinal
		if fn.Range != f.Functions[j].Statements {
			return model.SemanticResult{}, false
		}
		r.Functions[i].Range = project.SourceView()[u.file].Functions[j].Statements
	}
	r.Variables = slices.Clone(r.Variables)
	for i, v := range r.Variables {
		r.Variables[i].Statement = p.id(v.Statement)
	}
	r.Declarations = slices.Clone(r.Declarations)
	for i, v := range r.Declarations {
		r.Declarations[i].Statement = p.id(v.Statement)
	}
	r.Labels = slices.Clone(r.Labels)
	for i, v := range r.Labels {
		r.Labels[i].Body = p.id(v.Body)
	}
	r.Calls = slices.Clone(r.Calls)
	for i, v := range r.Calls {
		r.Calls[i] = p.call(v)
	}
	r.DynamicCallArguments = nil
	for id, args := range c.baseline.DynamicCallArguments {
		r.BindDynamicArguments(p.id(id), args)
	}
	r.Expressions = slices.Clone(r.Expressions)
	for i, v := range r.Expressions {
		r.Expressions[i] = p.expression(v)
	}
	r.RuntimeChecks = slices.Clone(r.RuntimeChecks)
	for i, v := range r.RuntimeChecks {
		r.RuntimeChecks[i].Statement = p.id(v.Statement)
		if text, ok := p.text[v.ConstructionOperand]; ok {
			r.RuntimeChecks[i].ConstructionOperand = text
		} else if v.ConstructionOperand.Owned() && c.project.SourceView()[0].IR.Text(v.ConstructionOperand) != project.SourceView()[0].IR.Text(v.ConstructionOperand) {
			return model.SemanticResult{}, false
		}
	}
	r.RuntimeEffects = slices.Clone(r.RuntimeEffects)
	for i, v := range r.RuntimeEffects {
		r.RuntimeEffects[i].Statement = p.id(v.Statement)
	}
	r.Candidates = slices.Clone(r.Candidates)
	analysis.OrderResults(&r)
	return r, true
}

func (c *ProjectionCache) merge(p *projectionPlan, project model.Project, r *model.SemanticResult) bool {
	old := c.baseline
	if len(r.Functions) != len(old.Functions) {
		return false
	}
	for j, v := range old.Functions {
		if r.Functions[j].At != v.At {
			return false
		}
		if i := c.owner(v.At); i >= 0 && !p.dirty[i] {
			r.Functions[j].HasReturnF = v.HasReturnF
		}
	}
	cached := func(at model.Location) bool {
		i := c.owner(at)
		if i < 0 || p.dirty[i] {
			return false
		}
		u := c.units[i]
		return u.body < u.end && at.Line >= int(project.SourceView()[u.file].Lines[u.body].Line)
	}
	sources := c.project.SourceView()
	cachedStatement := func(id model.StatementID) bool {
		stmt := sources[0].IR.StatementRef(id)
		return stmt != nil && stmt.Location.File > 0 && cached(model.Location{File: sources[stmt.Location.File-1].Path, Line: int(stmt.Location.Line)})
	}
	for _, binding := range old.Assignments.ByDetail {
		if cachedStatement(binding.Statement) {
			r.Assignments.Bind(project.SourceView()[0].IR, p.id(binding.Statement), binding.Mode)
		}
	}
	for _, v := range old.Candidates {
		if cached(v.At) {
			r.Candidates = append(r.Candidates, v)
		}
	}
	for _, v := range old.RuntimeEffects {
		if cachedStatement(v.Statement) {
			v.Statement = p.id(v.Statement)
			r.RuntimeEffects = append(r.RuntimeEffects, v)
		}
	}
	for _, v := range old.RuntimeChecks {
		if cachedStatement(v.Statement) {
			v.Statement = p.id(v.Statement)
			if text, ok := p.text[v.ConstructionOperand]; ok {
				v.ConstructionOperand = text
			}
			r.RuntimeChecks = append(r.RuntimeChecks, v)
		}
	}
	analysis.OrderResults(r)
	r.Labels = mergeBodies(c, cached, old.Labels, r.Labels, func(v model.LabelSymbol) model.Location { return v.At }, func(v model.LabelSymbol) model.LabelSymbol { v.Body = p.id(v.Body); return v })
	for id, args := range old.DynamicCallArguments {
		if cachedStatement(id) {
			r.BindDynamicArguments(p.id(id), args)
		}
	}
	r.Calls = mergeBodies(c, cached, old.Calls, r.Calls, func(v model.CallReference) model.Location { return v.At }, p.call)
	r.Expressions = mergeBodies(c, cached, old.Expressions, r.Expressions, func(v model.ExpressionReference) model.Location { return v.At }, p.expression)
	r.Forms = mergeBodies(c, cached, old.Forms, r.Forms, func(v model.FormReference) model.Location { return v.At }, nil)
	r.EventCalls = mergeBodies(c, cached, old.EventCalls, r.EventCalls, func(v model.EventCallReference) model.Location { return v.At }, nil)
	r.Jumps = mergeBodies(c, cached, old.Jumps, r.Jumps, func(v model.JumpReference) model.Location { return v.At }, nil)
	return true
}

func mergeBodies[T any](c *ProjectionCache, cached func(model.Location) bool, old, fresh []T, at func(T) model.Location, bind func(T) T) []T {
	var result []T
	next := 0
	for _, v := range old {
		loc := at(v)
		if !cached(loc) {
			continue
		}
		if result == nil {
			result = make([]T, 0, len(old))
		}
		for next < len(fresh) {
			other := at(fresh[next])
			if c.owner(other) >= 0 && (c.files[other.File] > c.files[loc.File] || other.File == loc.File && other.Line >= loc.Line) {
				break
			}
			result = append(result, fresh[next])
			next++
		}
		if bind != nil {
			v = bind(v)
		}
		result = append(result, v)
	}
	if result == nil {
		return fresh
	}
	return append(result, fresh[next:]...)
}

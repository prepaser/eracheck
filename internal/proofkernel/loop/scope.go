package loop

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func (s Scope) rangeWitness(claim RangeWitness) (RangeWitness, bool) {
	if s.source == nil {
		return RangeWitness{}, false
	}
	if claim.Array.Name != "" && !s.authenticatesArray(claim.Array) {
		return RangeWitness{}, false
	}
	claim.Header = s.source.lines[s.span.header].Text
	claim.Next = s.source.lines[s.span.next].Text
	claim.Body = nil
	claim.localScalars = s.localScalars()
	claim.source = s.source
	var physical []ExecutionPhysicalLine
	access := -1
	for i := s.span.header + 1; i < s.span.next; i++ {
		line := s.source.lines[i]
		if !line.Active {
			continue
		}
		if line.Ambiguous {
			return RangeWitness{}, false
		}
		if i == s.access {
			access = len(claim.Body)
		}
		claim.Body = append(claim.Body, strings.TrimSpace(line.Text))
		physical = append(physical, ExecutionPhysicalLine{Start: line.Line, End: line.EndLine})
	}
	if access < 0 {
		return RangeWitness{}, false
	}
	if claim.Execution != nil {
		execution := *claim.Execution
		if strings.TrimSpace(execution.Statement) != claim.Body[access] {
			return RangeWitness{}, false
		}
		execution.BodyIndex = access
		execution.Statement = claim.Body[access]
		execution.BodyLines = physical
		claim.Execution = &execution
	}
	return claim, true
}

func (s Scope) authenticatesArray(w source.ArrayDeclarationWitness) bool {
	if s.source == nil {
		return true
	}
	s.source.mu.Lock()
	context := s.source.context
	s.source.mu.Unlock()
	if context == nil {
		return true
	}
	catalog := context.Catalog()
	if catalog == nil {
		return false
	}
	owner := ""
	if s.span.function >= 0 && s.span.function < len(s.source.lines) {
		header := strings.TrimSpace(s.source.lines[s.span.function].Text)
		if !strings.HasPrefix(header, "@") {
			return false
		}
		owner = cfg.NameWithPolicy(header[1:], s.source.NamePolicy, policy.NameFunctions)
	}
	return catalog.ArrayForConsumer(owner, w)
}

func (s Scope) localScalars() map[string]bool {
	allowed, seen := map[string]bool{}, map[string]bool{}
	for i := s.span.function + 1; i < len(s.source.lines); i++ {
		line := s.source.lines[i]
		if !line.Active {
			continue
		}
		text := strings.TrimSpace(line.Text)
		if strings.HasPrefix(text, "@") {
			break
		}
		name, ok := cfg.SourceDeclarationName(text)
		if !ok {
			continue
		}
		name, ok = s.source.NamePolicy.Normalize(policy.NameVariables, name)
		if !ok || name == "" {
			continue
		}
		if seen[name] {
			allowed[name] = false
			continue
		}
		seen[name] = true
		if i >= s.span.header {
			continue
		}
		command, rest := sourceCommand(text)
		if command != "#DIM" {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) > 0 && (fields[0] == "DYNAMIC" || fields[0] == "STATIC") {
			fields = fields[1:]
		}
		if len(fields) == 0 || syntax.DeclarationModifier(fields[0]) {
			continue
		}
		parsed, dimensions, isString, valid := source.ArrayDeclarationWithEvidenceType(text, nil, policy.DefaultNamePolicy())
		parsedName, parsedOK := s.source.NamePolicy.Normalize(policy.NameVariables, parsed)
		allowed[name] = valid && parsedOK && !isString && parsedName == name && len(dimensions) == 1 && dimensions[0] == 1
	}
	return allowed
}

func (s Scope) bindIndex(index expr.ExprCertificate, array source.ArrayDeclarationWitness) bool {
	text := strings.TrimSpace(s.source.lines[s.access].Text)
	var operands []string
	if sourceIsAssignment(text) {
		left, right, _, ok := sourceAssignmentParts(text)
		if !ok {
			return false
		}
		operands = []string{left, right}
	} else {
		command, operand := sourceCommand(text)
		if command != "PRINTS" {
			return false
		}
		operands = []string{operand}
	}
	var contains func(syntax.Ref) bool
	contains = func(ref syntax.Ref) bool {
		node := ref.Node()
		arrayName, arrayOK := s.source.NamePolicy.Normalize(policy.NameVariables, array.Name)
		expressionName, expressionOK := s.source.NamePolicy.Normalize(policy.NameVariables, ref.Symbol())
		if node.Kind == syntax.Array && arrayOK && expressionOK && expressionName == arrayName && array.Dimension > 0 && int(node.Count) >= array.Dimension && expr.MatchSourceExpressionRef(ref.Arg(array.Dimension-1), index, index.Root) {
			return true
		}
		switch node.Kind {
		case syntax.Unary:
			return contains(ref.Child(node.Left))
		case syntax.Binary:
			return contains(ref.Child(node.Left)) || contains(ref.Child(node.Right))
		case syntax.Array:
			for i := 0; i < int(node.Count); i++ {
				if contains(ref.Arg(i)) {
					return true
				}
			}
		}
		return false
	}
	for _, text := range operands {
		if withExpressionPolicy(text, s.source.NamePolicy, policy.DefaultSyntaxPolicy(), contains) {
			return true
		}
	}
	return false
}

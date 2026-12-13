package lineage

import (
	"strconv"
	"strings"

	proofcfg "github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func certifiesFirstCaseDivisionZero(cfg CFGCertificate, at int, statement uint64) bool {
	if cfg.Authority == nil || !cfg.Authority.Valid() || at < 0 || at >= len(cfg.Nodes) {
		return false
	}
	command, raw := sourceCommandWithPolicy(cfg.Nodes[at].Source, cfg.SyntaxPolicy)
	if contracts.ExecutionFor(command).Operation != contracts.OpCase || !strings.ContainsAny(raw, "/%") {
		return false
	}
	cursor := syntax.NewTokenCursor(raw, cfg.SyntaxPolicy)
	marker, found := cursor.Pop()
	if !found || !strings.EqualFold(marker, "IS") {
		return false
	}
	operator, found := cursor.Pop()
	if !found || operator != "/" && operator != "%" || !runtimeCFGStatementMatches(cfg, at) {
		return false
	}
	view, ok := runtimeCFGSourceView(cfg)
	if !ok || !view.complete || at < 0 || at >= len(cfg.Nodes) {
		return false
	}
	index, found := view.statements[statement]
	if !found || index < 0 || index >= len(view.function.CFG.Nodes) {
		return false
	}
	count := len(cfg.Nodes)
	for count > 0 && trimSyntaxSpace(cfg.Nodes[count-1].Source, cfg.SyntaxPolicy) == "" {
		count--
	}
	if !(count == len(view.executable) && at < count && view.executable[at] == index || count == len(view.function.CFG.Nodes) && at == index) {
		return false
	}
	command, operand := sourceCommandWithPolicy(view.function.CFG.Nodes[index].Source, cfg.SyntaxPolicy)
	if contracts.ExecutionFor(command).Operation != contracts.OpCase {
		return false
	}
	cursor = syntax.NewTokenCursor(operand, cfg.SyntaxPolicy)
	marker, found = cursor.Pop()
	if !found || !strings.EqualFold(marker, "IS") {
		return false
	}
	operator, found = cursor.Pop()
	if !found || operator != "/" && operator != "%" {
		return false
	}
	name, found := cursor.Pop()
	if !found || !cursor.Done() {
		return false
	}
	var selectedName string
	literal, literalError := strconv.ParseInt(name, 10, 64)
	if literalError == nil {
		if literal != 0 {
			return false
		}
	} else {
		var known bool
		selectedName, known = cfg.NamePolicy.Normalize(NameVariables, name)
		if !known || selectedName == "" {
			return false
		}
	}
	previous := view.caseOwner(index)
	if previous < 0 {
		return false
	}
	headCommand, selection := sourceCommandWithPolicy(view.function.CFG.Nodes[previous].Source, cfg.SyntaxPolicy)
	if contracts.ExecutionFor(headCommand).Operation != contracts.OpSelect {
		return false
	}
	selected, parsed := syntax.ParseExecution(syntax.NewArena(), selection, cfg.NamePolicy, cfg.SyntaxPolicy)
	if !parsed || !selected.Valid() || selected.Node().Kind != syntax.Integer {
		return false
	}
	depth := 0
	for position := previous + 1; position < index; position++ {
		command, arguments := sourceCommandWithPolicy(view.function.CFG.Nodes[position].Source, cfg.SyntaxPolicy)
		switch contracts.ExecutionFor(command).Operation {
		case contracts.OpSelect:
			depth++
		case contracts.OpEndSelect:
			depth--
		case contracts.OpCaseElse:
			if depth == 0 {
				return false
			}
		case contracts.OpCase:
			if depth == 0 {
				if proofcfg.CaseConstructionLiteralFailure(arguments, cfg.NamePolicy, cfg.SyntaxPolicy) ||
					proofcfg.CaseSelectLiteralTypeMismatch(selection, arguments, cfg.NamePolicy, cfg.SyntaxPolicy) {
					return false
				}
				if !sourceCaseCannotMatch(arguments, selected.Node().Value, cfg.NamePolicy, cfg.SyntaxPolicy) {
					return false
				}
			}
		}
	}
	depth, end := 0, -1
	for position := previous; position < len(view.function.CFG.Nodes); position++ {
		current, _ := sourceCommandWithPolicy(view.function.CFG.Nodes[position].Source, cfg.SyntaxPolicy)
		operation := contracts.ExecutionFor(current).Operation
		if operation == contracts.OpSelect {
			depth++
		} else if operation == contracts.OpEndSelect {
			depth--
			if depth == 0 {
				end = position
				break
			}
		}
	}
	if end < 0 || engine.SourceProjectionHasOutsideEntry(view.function.CFG, previous, end) {
		return false
	}
	owner, ok := callSiteFunctionOwner(cfg.FunctionIdentity, cfg.NamePolicy)
	if !ok {
		return false
	}
	valueKnown, divisor := literalError == nil, int64(0)
	for _, line := range view.function.SourceLines {
		if !line.Active {
			continue
		}
		if line.Ambiguous {
			return false
		}
		source := trimSyntaxSpace(line.Source, cfg.SyntaxPolicy)
		if source == "" || strings.HasPrefix(source, ";") || strings.HasPrefix(source, "@") || strings.HasPrefix(source, "#") {
			continue
		}
		current, arguments := sourceCommandWithPolicy(source, cfg.SyntaxPolicy)
		if current == "SELECTCASE" {
			header, found := view.statements[line.ID]
			if found && header == previous {
				return valueKnown && divisor == 0 && cfg.Authority.Valid()
			}
		}
		if current == "PRINTL" && !strings.ContainsAny(arguments, "{%") && !strings.Contains(arguments, `\@`) {
			continue
		}
		if current == "SKIPDISP" {
			if _, err := strconv.ParseInt(strings.TrimSpace(arguments), 10, 64); err == nil {
				continue
			}
			return false
		}
		left, right, assignment, assigned := summarySourceAssignmentParts(source)
		if !assigned || assignment != "=" {
			return false
		}
		assignedName, known := cfg.NamePolicy.Normalize(NameVariables, strings.TrimSpace(left))
		integer, err := strconv.ParseInt(strings.TrimSpace(right), 10, 64)
		if !known || assignedName == "" || err != nil || !constructionLocalVariable(cfg, owner, assignedName) && !constructionGlobalVariable(cfg, owner, assignedName) {
			return false
		}
		if assignedName == selectedName {
			valueKnown, divisor = true, integer
		}
	}
	return false
}

func sourceCaseCannotMatch(source string, selected int, names NamePolicy, policy SyntaxPolicy) bool {
	clauses := syntax.SplitSourceTopLevel(source, ',')
	if len(clauses) == 0 {
		return false
	}
	for _, clause := range clauses {
		ref, parsed := syntax.ParseExecution(syntax.NewArena(), clause, names, policy)
		if !parsed || !sourceNumericExpression(ref, nil, names) {
			return false
		}
		value, known := syntax.EvaluateConstant(ref, nil, names)
		if known != syntax.ConstantKnown || !value.Constant() || value.Min == selected {
			return false
		}
	}
	return true
}

func (v *outputFunctionView) caseOwner(index int) int {
	v.caseOwnerOnce.Do(func() {
		v.caseOwners = make([]int, len(v.function.CFG.Nodes))
		var stack []int
		for i, node := range v.function.CFG.Nodes {
			command, _ := sourceCommandWithPolicy(node.Source, v.function.SyntaxPolicy)
			switch contracts.ExecutionFor(command).Operation {
			case contracts.OpSelect:
				stack = append(stack, i)
			case contracts.OpEndSelect:
				if len(stack) != 0 {
					stack = stack[:len(stack)-1]
				}
			case contracts.OpCase:
				if len(stack) != 0 {
					v.caseOwners[i] = stack[len(stack)-1] + 1
				}
			}
		}
	})
	return v.caseOwners[index] - 1
}

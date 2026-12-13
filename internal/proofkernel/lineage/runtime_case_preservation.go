package lineage

import (
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func runtimeSkippedCaseIncrementsPreserve(w RuntimeStatementPreservationWitness) bool {
	command, _ := sourceCommandWithPolicy(w.Source, w.SyntaxPolicy)
	if contracts.ExecutionFor(command).Operation != contracts.OpCase {
		return false
	}
	if w.outputCFG == nil || w.Authority == nil || !w.Authority.Valid() || !runtimeCFGStatementMatches(*w.outputCFG, w.SourceNode) {
		return false
	}
	cfg := *w.outputCFG
	view, ok := runtimeCFGSourceView(cfg)
	if !ok {
		return false
	}
	count := len(cfg.Nodes)
	for count > 0 && trimSyntaxSpace(cfg.Nodes[count-1].Source, cfg.SyntaxPolicy) == "" {
		count--
	}
	at := w.SourceNode
	if count == len(view.executable) && at >= 0 && at < count {
		at = view.executable[at]
	} else if count != len(view.function.CFG.Nodes) || at < 0 || at >= count {
		return false
	}
	nodes := view.function.CFG.Nodes
	command, operands := sourceCommandWithPolicy(nodes[at].Source, w.SyntaxPolicy)
	if contracts.ExecutionFor(command).Operation != contracts.OpCase {
		return false
	}
	owner := view.caseOwner(at)
	if owner < 0 {
		return false
	}
	_, selected := sourceCommandWithPolicy(nodes[owner].Source, w.SyntaxPolicy)
	selection, err := strconv.ParseInt(strings.TrimSpace(selected), 10, 64)
	if err != nil {
		return false
	}
	depth, end := 0, -1
	for i := owner; i < len(nodes); i++ {
		cmd, _ := sourceCommandWithPolicy(nodes[i].Source, w.SyntaxPolicy)
		switch contracts.ExecutionFor(cmd).Operation {
		case contracts.OpSelect:
			depth++
		case contracts.OpEndSelect:
			depth--
			if depth == 0 {
				end = i
			}
		}
		if end >= 0 {
			break
		}
	}
	if end < at || engine.SourceProjectionHasOutsideEntry(view.function.CFG, owner, end) {
		return false
	}
	parts, valid := syntax.SplitTopLevel(operands)
	if !valid || len(parts) < 2 {
		return false
	}
	matched := false
	for _, part := range parts {
		if number, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64); err == nil {
			matched = matched || number == selection
			continue
		}
		if !matched || !withSourceExpressionNamePolicy(part, w.NamePolicy, w.SyntaxPolicy, func(expr summaryExprRef) bool {
			if expr.node().kind != sourceUnary {
				return false
			}
			switch expr.symbol() {
			case "++", "--", "++post", "--post":
			default:
				return false
			}
			target := expr.child(expr.node().left)
			return target.valid() && target.node().kind == sourceIdentifier && simpleNestedDeclaration(target.symbol(), w.Declarations, w.NamePolicy, w.SyntaxPolicy, false)
		}) {
			return false
		}
	}
	return matched
}

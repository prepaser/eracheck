package proof

import (
	"strings"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	"github.com/prepaser/eracheck/internal/model"
)

type deferredGuardEntry struct {
	index  int
	source string
}

type deferredGuardIndex struct {
	count   int
	entries map[string][]deferredGuardEntry
}

func hasPendingRuntimeFailure(result *WorkResult, statement model.StatementID) bool {
	for _, index := range runtimeCheckIndexes(result, statement) {
		check := result.RuntimeChecks[index]
		if !check.Unreachable && !check.OnConstruction && (!check.Suppressed || check.DeferredFormatted) {
			return true
		}
	}
	return false
}

func (c abstractCheckContext) deferredGuardCandidates(ir flowir.Statement, statement model.StatementID, target string) []deferredGuardEntry {
	indexes := runtimeCheckIndexes(c.result, statement)
	cached, ok := c.result.deferredGuardIndexes[statement]
	if !ok || cached.count != len(indexes) {
		cached = deferredGuardIndex{count: len(indexes), entries: make(map[string][]deferredGuardEntry)}
		record := ir.Model.Reader.StatementRef(statement)
		if record == nil {
			return nil
		}
		detail, ok := ir.Model.Reader.StatementDetail(record.Detail)
		if !ok {
			return nil
		}
		calls := ir.Model.Reader.ExpressionCalls(detail.Calls)
		canonicalSources := make(map[string]string)
		for _, index := range indexes {
			check := c.result.RuntimeChecks[index]
			if !check.DeferredFormatted || check.Site == 0 || int(check.Site) > len(calls) {
				continue
			}
			call := calls[check.Site-1]
			source := ir.Model.Reader.Text(call.Text)
			if source == "" || !runtimeCheckTextContains(record.Text, call.Text) {
				continue
			}
			canonical, known := canonicalSources[source]
			if !known {
				store := model.NewExprStore()
				id, parsed := model.ParseExecutionExpressionWithPolicy(&store, source, runtimeCheckModelSyntaxPolicy(c.runtimeProof.SyntaxPolicy))
				if parsed {
					arena := &flowir.Arena{Store: &store, NamePolicy: ir.NamePolicy()}
					canonical = flowir.ExpressionSourceID(arena, id)
				}
				canonicalSources[source] = canonical
			}
			if canonical != "" {
				cached.entries[canonical] = append(cached.entries[canonical], deferredGuardEntry{index: index, source: source})
			}
		}
		if c.result.deferredGuardIndexes == nil {
			c.result.deferredGuardIndexes = make(map[model.StatementID]deferredGuardIndex)
		}
		c.result.deferredGuardIndexes[statement] = cached
	}
	return cached.entries[target]
}

func (c abstractCheckContext) formattedDeferredGuardFailure(at int, node flowcfg.Node, operand flowir.OperandIR, callID model.ExprID, state flowstate.Reader) (int, bool) {
	ir := flowcfg.CfgNodeIR(node)
	if ir.Model == nil || c.runtimeProof == nil || operand.Arena == nil || !operand.Arena.Contains(callID) {
		return 0, false
	}
	statement := model.StatementID(ir.Index())
	target := flowir.ExpressionSourceID(operand.Arena, callID)
	type evaluatedGuard struct {
		source   string
		args     [2]string
		operands model.GuardOperands
	}
	var evaluated map[evaluatedGuard]bool
	for _, candidate := range c.deferredGuardCandidates(ir, statement, target) {
		index := candidate.index
		check := c.result.RuntimeChecks[index]
		if !check.DeferredFormatted || !check.Suppressed || check.Unreachable || check.OnConstruction || check.ArgumentGuard == model.ArgumentGuardNone {
			continue
		}
		if !strings.Contains(operand.Source(), candidate.source) {
			continue
		}
		key := evaluatedGuard{source: candidate.source, operands: check.GuardOperands}
		canReuse := check.ArgumentGuard == model.ArgumentGuardNumericValue && strings.EqualFold(check.GuardBuiltin, "GETBIT")
		if canReuse {
			name, args, ok := graphicsRuntimeCall(node, check.Site)
			canReuse = ok && strings.EqualFold(name, "GETBIT") && len(args) == 2
			for i, arg := range args {
				if i < len(key.args) {
					key.args[i] = arg.Source()
				}
				term, valid := arg.Node()
				if !valid || term.Kind != model.ExprName && term.Kind != model.ExprInteger {
					canReuse = false
				}
			}
		}
		if canReuse && evaluated[key] {
			continue
		}
		check.DeferredFormatted = false
		detached := *c.result
		detached.RuntimeChecks = []model.RuntimeDiagnostic{check}
		detached.RuntimeCheckIndex = map[model.StatementID][]int{statement: {0}}
		context := c
		context.result = &detached
		ready := false
		context.checkGuardedMethodChecks(at, node, state, true, &ready)
		if !detached.RuntimeChecks[0].Suppressed {
			c.result.RuntimeChecks[index].Suppressed = false
			return index, true
		}
		if canReuse && ready {
			if evaluated == nil {
				evaluated = make(map[evaluatedGuard]bool)
			}
			evaluated[key] = true
		}
	}
	return 0, false
}

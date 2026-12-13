package proof

import (
	"strings"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/model"
)

func recordCycleCallExecution(sites CycleCallSites, nodes []flowcfg.Node, states flowcfg.States, skip []flowcfg.SkipDisplayState, authority *flowcertificate.SourceAuthorities) {
	if len(sites) == 0 || authority == nil {
		return
	}
	cache := runtimeCheckExecutionCache{}
	for at, node := range nodes {
		ir := flowcfg.CfgNodeIR(node)
		statement := model.StatementID(ir.Index())
		calls := sites[statement]
		if len(calls) == 0 {
			continue
		}
		state, reached := states.Reader(at)
		if !reached || ir.Model == nil {
			continue
		}
		outputSkipped := at < len(skip) && skip[at] == flowcfg.SkipDisplayOn && flowcfg.SkipDisplayOutputNode(nodes, at)
		record := ir.Model.Reader.StatementRef(statement)
		if record == nil {
			continue
		}
		detail, ok := ir.Model.Reader.StatementDetail(record.Detail)
		trace := ok && !ir.UncertainOperands() && (outputSkipped ||
			strings.ContainsAny(ir.Statement().Operands, `?&|\`))
		if trace && authority.Runtime.Engine != "emuera-1824" {
			trace = !floweval.UniqueRestructureMethod(node.Command())
			for _, call := range ir.Model.Reader.ExpressionCalls(detail.Calls) {
				if floweval.UniqueRestructureMethod(flowir.Key(ir.Model.Reader.Symbol(call.Target))) {
					trace = false
					break
				}
			}
		}
		for site, result := range calls {
			if result&cycleCallPossible != 0 {
				continue
			}
			if trace && (outputSkipped || runtimeCheckCallSkippedWithCache(&cache, node, site, state, authority)) {
				calls[site] |= cycleCallSkipped
			} else {
				calls[site] |= cycleCallPossible
			}
		}
	}
}

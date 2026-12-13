package proof

import (
	"strings"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	"github.com/prepaser/eracheck/internal/model"
)

func (c abstractCheckContext) suppressDataTableColumnTailChecks(node flowcfg.Node, statement model.StatementID) {
	ir := flowcfg.CfgNodeIR(node)
	if ir.Model == nil {
		return
	}
	reader := ir.Model.Reader
	record := reader.StatementRef(statement)
	if record == nil {
		return
	}
	detail, ok := reader.StatementDetail(record.Detail)
	if !ok {
		return
	}
	calls := reader.ExpressionCalls(detail.Calls)
	indexes := runtimeCheckIndexes(c.result, statement)
	for _, index := range indexes {
		check := c.result.RuntimeChecks[index]
		if !check.DataTableColumnType || check.Suppressed || check.Unreachable || check.OnConstruction {
			continue
		}
		var args []model.OperandRecord
		if check.Site == 0 {
			if !strings.EqualFold(node.Command(), "DT_COLUMN_ADD") {
				continue
			}
			args = reader.Operands(detail.Operands)
		} else if int(check.Site) <= len(calls) {
			call := calls[check.Site-1]
			if !strings.EqualFold(reader.Symbol(call.Target), "DT_COLUMN_ADD") {
				continue
			}
			args = reader.Operands(call.Arguments)
		}
		if len(args) < 4 {
			continue
		}
		for _, innerIndex := range indexes {
			inner := &c.result.RuntimeChecks[innerIndex]
			if inner.OnConstruction || inner.Site == 0 || int(inner.Site) > len(calls) {
				continue
			}
			for _, arg := range args[3:] {
				if runtimeCheckTextContains(arg.Text, calls[inner.Site-1].Text) {
					inner.Unreachable = true
					break
				}
			}
		}
	}
}

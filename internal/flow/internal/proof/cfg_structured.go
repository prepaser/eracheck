package proof

import (
	"strings"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func inputConstructionFails(result *WorkResult, node flowcfg.Node, state flowstate.Reader) bool {
	if contracts.InputCommandAvailable(node.Command(), "emuera-em") || contracts.InputCommandAvailable(node.Command(), "emuera-1824") {
		statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
		for _, index := range runtimeCheckIndexes(result, statement) {
			check := result.RuntimeChecks[index]
			if check.Statement == statement && check.OnConstruction && !check.Suppressed && check.Candidate.Code == "ERA146" {
				return true
			}
		}
	}
	switch node.Command() {
	case "INPUTS", "ONEINPUTS", "BINPUTS", "ONEBINPUTS":
	default:
		return false
	}
	operands := flowir.SplitArguments(node.Operands())
	if len(operands) == 0 {
		return false
	}
	text := strings.TrimSpace(operands[0])
	if len(text) < 2 || text[0] != '{' || text[len(text)-1] != '}' {
		return false
	}
	operand := flowir.NewOperandIRIn(nil, text[1:len(text)-1])
	return operand.Parsed && floweval.LoadTimeReductionZeroDivision(operand.Arena, operand.Expression, state)
}

func checkSkipDisplayInputs(r *WorkResult, nodes []flowcfg.Node, states, user []flowcfg.SkipDisplayState, reached []bool, engine string, verifyReachable func(int) bool) {
	for i, node := range nodes {
		if reached[i] && states[i] == flowcfg.SkipDisplayOn && user[i] == flowcfg.SkipDisplayOn && contracts.InputCommandAvailable(node.Command(), engine) && verifiedNodeReachable(verifyReachable, i) {
			Add(r, node.Location(), flowreport.Error, "ERA215", node.Command()+" cannot run while a proven SKIPDISP state is active")
		}
	}
}

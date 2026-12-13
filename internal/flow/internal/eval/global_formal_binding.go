package eval

import (
	"strconv"
	"strings"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func applyGlobalFormalBindings(out flowstate.Editor, summary flowcall.Summary, invocation flowcall.SummaryInvocation, authenticated bool, command string, selector abstractTargetSelector) {
	if !authenticated || invocation.Optional || invocation.Tail || command != "CALL" && command != "CALLF" ||
		summary.Capability == nil || !summary.Capability.ValidForRevision(summary.SourceRevision) || len(invocation.Args) != summary.ParameterCount {
		return
	}
	values := make([]int, len(invocation.Args))
	for i, argument := range invocation.Args {
		value, err := strconv.Atoi(strings.TrimSpace(argument))
		if err != nil {
			return
		}
		values[i] = value
	}
	for i, value := range values {
		if target, ok := summary.Capability.GlobalFormalBinding(i); ok {
			setFunctionEffectAliasesAt(out, target, flowvalue.Constant(value), selector)
		}
	}
}

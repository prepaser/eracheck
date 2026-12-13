package cfg

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

type EmptyCFGHooks struct{}

func (EmptyCFGHooks) PreserveFacts(int, Node, flowstate.Reader, flowstate.Editor) {}

func (EmptyCFGHooks) ResolveForm(Node, flowstate.Reader, string) (flowcall.Call, bool) {
	return flowcall.Call{}, false
}

func (EmptyCFGHooks) RefineResourceEdge(_ int, _ int, _ flowstate.Reader) (string, flowvalue.Value, bool) {
	return "", flowvalue.Value{}, false
}

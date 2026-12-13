package initial

import (
	"strconv"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
)

type multiResourceArgumentPlan struct {
	resources []int
}

func multiResourceArgumentPlanFor(name string) (multiResourceArgumentPlan, bool) {
	switch name {
	case "GDRAWG", "GDRAWGWITHROTATE":
		return multiResourceArgumentPlan{resources: []int{0, 1}}, true
	case "GDRAWGWITHMASK":
		return multiResourceArgumentPlan{resources: []int{0, 1, 2}}, true
	case "GDRAWSPRITE":
		return multiResourceArgumentPlan{resources: []int{0, 1}}, true
	default:
		return multiResourceArgumentPlan{}, false
	}
}

// multiResourceArgumentOrder returns the arguments that may execute after
// each resource lookup. An absent lookup stops evaluation; an unknown lookup
// leaves the suffix to the caller for invalidation.
func multiResourceArgumentOrder(name string, count int, states []loaderResourceState) ([]int, bool) {
	plan, ok := multiResourceArgumentPlanFor(name)
	if !ok {
		return nil, false
	}
	order := make([]int, 0, count)
	for position, index := range plan.resources {
		if index >= count {
			break
		}
		order = append(order, index)
		state := loaderResourceUnknown
		if position < len(states) {
			state = states[position]
		}
		if state != loaderResourcePresent {
			return order, true
		}
	}
	if multiResourceSuffixMaySkip(name) {
		return order, true
	}
	resourceSet := make(map[int]struct{}, len(plan.resources))
	for _, index := range plan.resources {
		resourceSet[index] = struct{}{}
	}
	for index := 0; index < count; index++ {
		if _, resource := resourceSet[index]; !resource {
			order = append(order, index)
		}
	}
	return order, true
}

func multiResourceSuffixMaySkip(name string) bool {
	return name == "GDRAWGWITHMASK" || name == "GDRAWSPRITE"
}

func multiResourceArgumentFamily(name string, index int) string {
	if name == "GDRAWSPRITE" && index == 1 {
		return "sprite:"
	}
	return "graphics:"
}

func multiResourceArgumentResourceKey(name string, reader expr.Reader, args []model.ExprID, index int) (string, bool) {
	plan, ok := multiResourceArgumentPlanFor(name)
	if !ok || index < 0 || index >= len(args) {
		return "", false
	}
	isResource := false
	for _, resourceIndex := range plan.resources {
		if resourceIndex == index {
			isResource = true
			break
		}
	}
	if !isResource {
		return "", false
	}
	node, ok := reader.Expr(args[index])
	if !ok {
		return "", false
	}
	switch node.Kind {
	case model.ExprInteger:
		return multiResourceArgumentFamily(name, index) + strconv.Itoa(node.Integer()), true
	case model.ExprString:
		if node.FormattedDynamic() {
			return "", false
		}
		return multiResourceArgumentFamily(name, index) + reader.Symbol(node.Symbol()), true
	default:
		return "", false
	}
}

func (e *Engine) multiResourceArgumentState(name string, reader expr.Reader, args []model.ExprID, index int) loaderResourceState {
	if e.loaderResourcesUnknown {
		return loaderResourceUnknown
	}
	key, ok := multiResourceArgumentResourceKey(name, reader, args, index)
	if !ok {
		return loaderResourceUnknown
	}
	if multiResourceArgumentFamily(name, index) == "sprite:" {
		return loaderResourceUnknown
	}
	if state, exists := e.loaderResources[key]; exists {
		if state == loaderResourcePresent {
			return loaderResourceUnknown
		}
		return state
	}
	return loaderResourceAbsent
}

// visitMultiResourceArguments replays resource checks in native order. It
// returns true when name is a multi-resource method and consumed the call.
func (e *Engine) visitMultiResourceArguments(name string, reader expr.Reader, args []model.ExprID, visit, invalidate func(model.ExprID)) bool {
	plan, ok := multiResourceArgumentPlanFor(name)
	if !ok {
		return false
	}
	states := make([]loaderResourceState, len(plan.resources))
	for position, index := range plan.resources {
		states[position] = e.multiResourceArgumentState(name, reader, args, index)
	}
	order, _ := multiResourceArgumentOrder(name, len(args), states)
	for _, index := range order {
		visit(args[index])
	}
	allPresent := true
	for position, state := range states {
		if state == loaderResourceUnknown {
			allPresent = false
			start := plan.resources[position] + 1
			if position+1 < len(plan.resources) {
				start = plan.resources[position+1]
			}
			for index := start; index < len(args); index++ {
				invalidate(args[index])
			}
			break
		}
		if state == loaderResourceAbsent {
			allPresent = false
			break
		}
	}
	if allPresent && multiResourceSuffixMaySkip(name) {
		start := plan.resources[len(plan.resources)-1] + 1
		for index := start; index < len(args); index++ {
			invalidate(args[index])
		}
	}
	return true
}

package eval

import (
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/model"

	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func CharacterDataFactCoordinates(fact string, policies ...pkpolicy.NamePolicy) (string, []int, bool) {
	if !strings.HasPrefix(fact, flowvalue.AbstractArrayPrefix) {
		return "", nil, false
	}
	parts := strings.Split(strings.TrimPrefix(fact, flowvalue.AbstractArrayPrefix), ":")
	if len(parts) < 2 || parts[0] == "" {
		return "", nil, false
	}
	coordinates := make([]int, len(parts)-1)
	for index, part := range parts[1:] {
		value, err := strconv.Atoi(part)
		if err != nil || value < 0 || strconv.Itoa(value) != part {
			return "", nil, false
		}
		coordinates[index] = value
	}
	policy := pkpolicy.NamePolicy{}
	if len(policies) != 0 {
		policy = policies[0]
	}
	name, ok := policy.Normalize(pkpolicy.NameVariables, parts[0])
	return name, coordinates, ok && name != ""
}

func CharacterDataFactNameEqual(left, right string, policy pkpolicy.NamePolicy) bool {
	return policy.Equal(pkpolicy.NameVariables, left, right)
}

func ReplaceRuntimeFactTransition(transitions []pklineage.RuntimeFactTransition, replacement pklineage.RuntimeFactTransition) []pklineage.RuntimeFactTransition {
	for index := range transitions {
		if transitions[index].Node == replacement.Node {
			transitions[index] = replacement
			return transitions
		}
	}
	return append(transitions, replacement)
}

func LiteralArrayTargetSuffix(target flowir.OperandIR) string {
	node, ok := target.Node()
	if !ok || node.Kind != model.ExprArray {
		return ""
	}
	var suffix strings.Builder
	for axis := range int(node.Count) {
		index := target.Arena.ArgumentAt(int(node.Left) + axis)
		value := target.Arena.NodeAt(index).Integer()
		suffix.WriteByte(':')
		suffix.WriteString(strconv.Itoa(value))
	}
	return suffix.String()
}

func CharacterDataFactCoords(fact string, policies ...pkpolicy.NamePolicy) []int {
	_, coordinates, ok := CharacterDataFactCoordinates(fact, policies...)
	if !ok {
		return nil
	}
	return coordinates
}

func SlicesEqualInts(left, right []int) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

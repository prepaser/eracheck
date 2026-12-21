package source

import (
	"strings"

	"github.com/prepaser/eracheck/internal/runtimelex"
)

type decisionNode struct{ variable, low, high int }
type decisionKey struct{ variable, low, high int }
type decisionPair struct{ left, right int }
type guardDecision struct {
	nodes       []decisionNode
	unique      map[decisionKey]int
	conjunction map[decisionPair]int
	negated     map[int]int
	limit       int
	failed      bool
}

func newGuardDecision(limit int) *guardDecision {
	return &guardDecision{nodes: []decisionNode{{}, {}}, unique: make(map[decisionKey]int), conjunction: make(map[decisionPair]int), negated: map[int]int{0: 1, 1: 0}, limit: limit}
}
func (d *guardDecision) node(variable, low, high int) int {
	if low == high {
		return low
	}
	key := decisionKey{variable, low, high}
	if v, ok := d.unique[key]; ok {
		return v
	}
	if len(d.nodes) >= d.limit {
		d.failed = true
		return 0
	}
	result := len(d.nodes)
	d.nodes = append(d.nodes, decisionNode{variable, low, high})
	d.unique[key] = result
	return result
}
func (d *guardDecision) not(value int) int {
	if v, ok := d.negated[value]; ok {
		return v
	}
	n := d.nodes[value]
	v := d.node(n.variable, d.not(n.low), d.not(n.high))
	d.negated[value] = v
	return v
}
func (d *guardDecision) and(a, b int) int {
	if a == 0 || b == 0 {
		return 0
	}
	if a == 1 {
		return b
	}
	if b == 1 || a == b {
		return a
	}
	if a > b {
		a, b = b, a
	}
	key := decisionPair{a, b}
	if v, ok := d.conjunction[key]; ok {
		return v
	}
	left, right := d.nodes[a], d.nodes[b]
	variable := min(left.variable, right.variable)
	al, ah := a, a
	if left.variable == variable {
		al, ah = left.low, left.high
	}
	bl, bh := b, b
	if right.variable == variable {
		bl, bh = right.low, right.high
	}
	result := d.node(variable, d.and(al, bl), d.and(ah, bh))
	d.conjunction[key] = result
	return result
}
func (d *guardDecision) or(a, b int) int { return d.not(d.and(d.not(a), d.not(b))) }

// ConditionalUnitChoices supplies one assignment per distinct set of active
// source lines. The reduced decision graph proves that those assignments cover
// every combination, including conditions hidden by an earlier ELSEIF.
func ConditionalUnitChoices(raws []ConditionalFile, group ConditionalUnitGroup, debug bool, limit int) ([]map[string]bool, bool) {
	if len(group.Names) == 0 || limit < 1 {
		return nil, false
	}
	known, ok := simpleMacroDefinitions(raws)
	if !ok {
		return nil, false
	}
	variables := make(map[string]int, len(group.Names))
	for i, name := range group.Names {
		variables[name] = i
	}
	d := newGuardDecision(max(4096, min(limit, 16384)*64))
	value := func(name string) (int, bool) {
		if known[name] {
			return 1, true
		}
		index, found := variables[name]
		if !found {
			return 0, false
		}
		return d.node(index, 0, 1), true
	}
	var predicates []int
	for _, unit := range group.Units {
		if unit.File < 0 || unit.File >= len(raws) {
			return nil, false
		}
		lines := raws[unit.File].lines
		for _, section := range unit.Sections {
			if section.First == 0 || section.Last > uint32(len(lines)) {
				return nil, false
			}
			type frame struct{ current, taken int }
			var stack []frame
			for _, raw := range lines[section.First-1 : section.Last] {
				line := strings.TrimSpace(raw)
				if line == "" || strings.HasPrefix(line, ";") {
					continue
				}
				if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
					kind, name := parseGuard(line[1:len(line)-1], raws[unit.File].fullWidth)
					switch {
					case kind.Opens():
						var c int
						if kind == runtimelex.DirectiveIfDebug {
							if debug {
								c = 1
							}
						} else if kind == runtimelex.DirectiveIfNDebug {
							if !debug {
								c = 1
							}
						} else {
							var valid bool
							c, valid = value(name)
							if !valid {
								return nil, false
							}
						}
						stack = append(stack, frame{c, c})
					case kind == runtimelex.DirectiveElseIf:
						if len(stack) == 0 {
							return nil, false
						}
						c, valid := value(name)
						if !valid {
							return nil, false
						}
						top := &stack[len(stack)-1]
						top.current = d.and(d.not(top.taken), c)
						top.taken = d.or(top.taken, c)
					case kind == runtimelex.DirectiveElse:
						if len(stack) == 0 {
							return nil, false
						}
						top := &stack[len(stack)-1]
						top.current = d.not(top.taken)
						top.taken = 1
					case kind == runtimelex.DirectiveEndIf:
						if len(stack) == 0 {
							return nil, false
						}
						stack = stack[:len(stack)-1]
					default:
						return nil, false
					}
					continue
				}
				if len(stack) == 0 {
					return nil, false
				}
				predicates = append(predicates, stack[len(stack)-1].current)
			}
			if len(stack) != 0 {
				return nil, false
			}
		}
	}
	if d.failed {
		return nil, false
	}
	// Each partition describes exactly the assignments with the same active rows.
	partitions := []int{1}
	for _, predicate := range predicates {
		inverse := d.not(predicate)
		next := make([]int, 0, len(partitions))
		for _, part := range partitions {
			if no := d.and(part, inverse); no != 0 {
				next = append(next, no)
			}
			if yes := d.and(part, predicate); yes != 0 {
				next = append(next, yes)
			}
			if d.failed || len(next) > limit {
				return nil, false
			}
		}
		partitions = next
	}
	choices := make([]map[string]bool, 0, len(partitions))
	for _, root := range partitions {
		assignment := make(map[string]bool, len(group.Names))
		for _, name := range group.Names {
			assignment[name] = false
		}
		for root > 1 {
			n := d.nodes[root]
			if n.low != 0 {
				root = n.low
			} else {
				assignment[group.Names[n.variable]] = true
				root = n.high
			}
		}
		if root != 1 {
			return nil, false
		}
		choices = append(choices, assignment)
	}
	return choices, !d.failed && len(choices) > 0
}

// VerifyConditionalUnitChoices reconstructs coverage from source instead of
// trusting the scheduler's assignments.
func VerifyConditionalUnitChoices(raws []ConditionalFile, choices []map[string]bool, debug bool) bool {
	if len(choices) == 0 {
		return false
	}
	var expected []map[string]bool
	group, ok := ConditionalUnitGroupForChoice(raws, choices[0])
	if ok {
		expected, ok = ConditionalUnitChoices(raws, group, debug, len(choices))
	} else {
		groups, valid := ConditionalUnitGroups(raws)
		if !valid {
			return false
		}
		expected, ok = IndependentChoices(raws, groups, debug, len(choices))
	}
	if !ok || len(expected) != len(choices) {
		return false
	}
	for i, choice := range choices {
		if len(choice) != len(expected[i]) {
			return false
		}
		for name, value := range expected[i] {
			if actual, exists := choice[name]; !exists || actual != value {
				return false
			}
		}
	}
	return true
}

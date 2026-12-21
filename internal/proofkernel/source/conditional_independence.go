package source

import (
	"slices"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

// IndependentConditionalUnits recognizes straight-line functions where guard
// groups write disjoint scalar locals and only one group feeds the final expression.
// Other programs retain the full-configuration analysis.
func IndependentConditionalUnits(raws []string, groups []ConditionalUnitGroup) bool {
	if slices.ContainsFunc(raws, hasMacroMutation) {
		return false
	}
	type owner struct {
		file        int
		first, last uint32
	}
	owners := make(map[owner][]int)
	for i, g := range groups {
		for _, u := range g.Units {
			o := owner{u.File, u.First, u.Last}
			if !slices.Contains(owners[o], i) {
				owners[o] = append(owners[o], i)
			}
		}
	}
	if len(owners) == 0 {
		return false
	}
	for scope, indices := range owners {
		if scope.file < 0 || scope.file >= len(raws) {
			return false
		}
		lines := strings.Split(strings.TrimSuffix(raws[scope.file], "\n"), "\n")
		if scope.first == 0 || scope.last > uint32(len(lines)) {
			return false
		}
		locals := make(map[string]bool)
		assigned := make(map[string]int)
		var read []string
		output, returned := false, false
		for n := scope.first + 1; n <= scope.last; n++ {
			line := strings.TrimSpace(lines[n-1])
			if strings.HasPrefix(line, ";!;") || strings.HasPrefix(line, ";#;") || strings.HasPrefix(line, ";^;") {
				return false
			}
			if line == "" || strings.HasPrefix(line, ";") {
				continue
			}
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				continue
			}
			inside := -1
			for _, index := range indices {
				for _, u := range groups[index].Units {
					if u.File != scope.file || u.First != scope.first {
						continue
					}
					for _, section := range u.Sections {
						if n >= section.First && n <= section.Last {
							inside = index
						}
					}
				}
			}
			if strings.HasPrefix(line, "#DIM ") && inside < 0 && !output {
				name := strings.TrimSpace(strings.TrimPrefix(line, "#DIM "))
				if !guardIdentifier(name) || name != strings.ToUpper(name) {
					return false
				}
				if locals[name] {
					return false
				}
				locals[name] = true
				continue
			}
			if inside >= 0 && !output {
				command, text, _ := strings.Cut(line, " ")
				if plainOutput(command) && guardIdentifier(strings.TrimSpace(text)) {
					continue
				}
			}
			if name, _, ok := guardConstantAssignment(GuardedLine{Text: line}); ok && !output {
				name = strings.TrimSpace(name)
				if name != strings.ToUpper(name) || !locals[name] {
					return false
				}
				if inside >= 0 {
					if prior, exists := assigned[name]; exists && prior != inside {
						return false
					}
					assigned[name] = inside
				}
				continue
			}
			if line == "SKIPDISP 0" && inside < 0 && !output {
				continue
			}
			if strings.HasPrefix(line, "PRINTV ") && inside < 0 && !output {
				expr, ok := syntax.ParseDefault(syntax.NewArena(), strings.TrimSpace(strings.TrimPrefix(line, "PRINTV ")))
				if !ok {
					return false
				}
				var collect func(syntax.Ref) bool
				collect = func(ref syntax.Ref) bool {
					node := ref.Node()
					switch ref.Kind() {
					case syntax.Integer:
						return true
					case syntax.Identifier:
						name := ref.Symbol()
						if name != strings.ToUpper(name) || !locals[name] {
							return false
						}
						read = append(read, name)
						return true
					case syntax.Unary:
						switch ref.Symbol() {
						case "+", "-", "!", "~":
							return collect(ref.Child(node.Left))
						}
						return false
					case syntax.Binary:
						return collect(ref.Child(node.Left)) && collect(ref.Child(node.Right))
					case syntax.Conditional:
						return collect(ref.Child(node.Left)) && collect(ref.Child(node.Right)) && collect(ref.Child(node.Third))
					default:
						return false
					}
				}
				if !collect(expr) {
					return false
				}
				output = true
				continue
			}
			if line == "RETURN" && inside < 0 && output && !returned {
				returned = true
				continue
			}
			return false
		}
		if !output || !returned {
			return false
		}
		dependency := -1
		for _, name := range read {
			if index, exists := assigned[name]; exists {
				if dependency >= 0 && dependency != index {
					return false
				}
				dependency = index
			}
		}
	}
	return true
}

// Independent outputs each depend on at most one group. One replay can
// therefore cover a representative of every group at the same time.
func IndependentChoices(raws []string, groups []ConditionalUnitGroup, debug bool, limit int) ([]map[string]bool, bool) {
	if !IndependentConditionalUnits(raws, groups) {
		return nil, false
	}
	columns := make([][]map[string]bool, len(groups))
	rows := 0
	for i, group := range groups {
		choices, ok := ConditionalUnitChoices(raws, group, debug, limit)
		if !ok {
			return nil, false
		}
		rows = max(rows, len(choices))
		columns[i] = choices
	}
	result := make([]map[string]bool, rows)
	for i := range rows {
		result[i] = make(map[string]bool)
		for _, col := range columns {
			for name, value := range col[i%len(col)] {
				result[i][name] = value
			}
		}
	}
	return result, true
}

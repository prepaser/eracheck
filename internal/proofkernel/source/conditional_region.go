package source

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

type GuardedLine struct {
	Line, OpenLine, Arm uint32
	Text                string
	Active              bool
}

type GuardRole uint8

const (
	GuardNone GuardRole = iota
	GuardAnchor
	GuardOptional
	GuardDefinite
	GuardInactive
	GuardOmit
)

type GuardRegion struct {
	FullWidth bool
	First     uint32
	Debug     bool
	Rows      []GuardedLine
}

type guardedRegionReader interface {
	FileGuardRegionCount(file int) int
	FileGuardRegion(file, index int) (string, GuardRegion)
}

func validateGuardRegions(reader Reader, file int, lines []Line) bool {
	guarded := false
	for _, line := range lines {
		guarded = guarded || line.GuardRole != GuardNone
	}
	if !guarded {
		return true
	}
	source, ok := reader.(guardedRegionReader)
	if !ok {
		return false
	}
	actual := make(map[uint32]int, len(lines))
	previous := make([]int, len(lines))
	last := -1
	for index, line := range lines {
		previous[index] = last
		if line.Line != 0 {
			if _, duplicate := actual[line.Line]; duplicate {
				return false
			}
			actual[line.Line] = index
		}
		if line.Active {
			last = index
		}
	}
	claimed := make(map[uint32]bool)
	groups := make(map[uint32][2]uint32)
	for index := range source.FileGuardRegionCount(file) {
		raw, region := source.FileGuardRegion(file, index)
		if index, ok := actual[region.First]; ok && previous[index] >= 0 {
			line := lines[previous[index]]
			fields := strings.Fields(line.Text)
			if len(fields) != 0 && strings.EqualFold(fields[0], "SIF") {
				return false
			}
		}
		roles, valid := ProjectConditionalRegion(raw, region)
		if !valid {
			return false
		}
		for _, row := range region.Rows {
			index, found := actual[row.Line]
			if !found {
				return false
			}
			line := lines[index]
			if line.ID == 0 || line.Text != row.Text || line.Line != line.EndLine {
				return false
			}
			role := roles[row.Line]
			if role == GuardNone {
				continue
			}
			if claimed[row.Line] || line.GuardRole != role || line.GuardDebug != region.Debug || line.Ambiguous || line.ConditionalDepth != 0 {
				return false
			}
			if role == GuardOptional {
				guard := [2]uint32{row.OpenLine, row.Arm}
				if line.GuardGroup == 0 {
					return false
				}
				if prior, found := groups[line.GuardGroup]; found && prior != guard {
					return false
				}
				groups[line.GuardGroup] = guard
			} else if line.GuardGroup != 0 {
				return false
			}
			active := role == GuardAnchor || role == GuardOptional || role == GuardDefinite
			if line.Active != active {
				return false
			}
			claimed[row.Line] = true
		}
	}
	for _, line := range lines {
		if line.GuardRole != GuardNone && !claimed[line.Line] {
			return false
		}
	}
	return true
}

func ProjectConditionalRegion(raw string, region GuardRegion) (map[uint32]GuardRole, bool) {
	if !validConditionalRegion(raw, region.First, region.Rows, region.Debug, region.FullWidth) {
		return nil, false
	}
	type frame struct {
		known, enabled, unknown, elseSeen, eligible, nested, nestedControl, hasPrint bool
		arms                                                                         [][]GuardedLine
		nestedWrites                                                                 map[string][]GuardedLine
	}
	var stack []frame
	roles := make(map[uint32]GuardRole)
	var returns []uint32
	for _, row := range region.Rows {
		if row.Line < region.First {
			continue
		}
		text := strings.TrimSpace(row.Text)
		if strings.HasPrefix(text, "[") && strings.HasSuffix(text, "]") {
			kind, _ := parseGuard(text[1:len(text)-1], region.FullWidth)
			roles[row.Line] = GuardOmit
			switch {
			case kind.Opens():
				known := kind == runtimelex.DirectiveIfDebug || kind == runtimelex.DirectiveIfNDebug
				for i := range stack {
					stack[i].nested = true
				}
				stack = append(stack, frame{known: known, enabled: region.Debug == (kind == runtimelex.DirectiveIfDebug), unknown: !known, eligible: true, arms: [][]GuardedLine{{}}})
				if row.Line == region.First {
					roles[row.Line] = GuardAnchor
				}
			case kind == runtimelex.DirectiveEndIf:
				top := stack[len(stack)-1]
				if top.unknown && top.elseSeen && top.eligible && !top.nestedControl && len(top.arms) > 1 {
					returns := !top.hasPrint && !top.nested
					for _, arm := range top.arms {
						returns = returns && len(arm) == 1 && strings.TrimSpace(arm[0].Text) == "RETURN"
					}
					if returns {
						for i, arm := range top.arms {
							roles[arm[0].Line] = GuardOmit
							if i == 0 {
								roles[arm[0].Line] = GuardDefinite
							}
						}
					} else {
						finals := make([]map[string]guardAssignment, len(top.arms))
						hasReturn := false
						for i, arm := range top.arms {
							finals[i] = make(map[string]guardAssignment)
							for _, item := range arm {
								if strings.TrimSpace(item.Text) == "RETURN" {
									hasReturn = true
									continue
								}
								name, value, ok := guardConstantAssignment(item)
								if !ok {
									hasReturn = true
									continue
								}
								finals[i][name] = guardAssignment{item.Line, value}
							}
						}
						if !hasReturn {
							for name, first := range finals[0] {
								latest := first
								matches := true
								for _, arm := range finals[1:] {
									current, ok := arm[name]
									if !ok || current.value != first.value {
										matches = false
										break
									}
									if current.line > latest.line {
										latest = current
									}
								}
								if !matches {
									continue
								}
								for _, arm := range finals {
									current := arm[name]
									for _, item := range top.nestedWrites[name] {
										_, value, ok := guardConstantAssignment(item)
										if item.Line > current.line && (!ok || value != first.value) {
											matches = false
											break
										}
									}
									if !matches {
										break
									}
								}
								if matches {
									roles[latest.line] = GuardDefinite
								}
							}
						}
					}
				}
				stack = stack[:len(stack)-1]
			case kind == runtimelex.DirectiveElse:
				top := &stack[len(stack)-1]
				top.enabled = !top.enabled
				top.elseSeen = true
				top.arms = append(top.arms, nil)
			case kind == runtimelex.DirectiveElseIf:
				top := &stack[len(stack)-1]
				top.known = false
				top.arms = append(top.arms, nil)
			}
			continue
		}
		if len(stack) == 0 {
			return nil, false
		}
		top := &stack[len(stack)-1]
		switch {
		case !top.known:
			roles[row.Line] = GuardOptional
		case top.enabled:
			roles[row.Line] = GuardDefinite
		default:
			roles[row.Line] = GuardInactive
		}
		name, _, _, assignment := syntax.StatementAssignmentParts(text, policy.DefaultSyntaxPolicy())
		if text == "RETURN" {
			returns = append(returns, row.Line)
		}
		if roles[row.Line] != GuardInactive {
			for i := 0; i+1 < len(stack); i++ {
				if text == "RETURN" {
					stack[i].nestedControl = true
				}
				if assignment {
					if stack[i].nestedWrites == nil {
						stack[i].nestedWrites = make(map[string][]GuardedLine)
					}
					stack[i].nestedWrites[name] = append(stack[i].nestedWrites[name], row)
				}
			}
		}
		if top.unknown {
			if assignment || text == "RETURN" {
				top.arms[len(top.arms)-1] = append(top.arms[len(top.arms)-1], row)
			} else {
				top.hasPrint = true
			}
		}
	}
	for _, line := range returns {
		if roles[line] != GuardDefinite && roles[line] != GuardInactive && roles[line] != GuardOmit {
			return nil, false
		}
	}
	return roles, len(stack) == 0
}

type guardAssignment struct {
	line  uint32
	value int
}

func guardConstantAssignment(row GuardedLine) (string, int, bool) {
	left, right, op, ok := syntax.StatementAssignmentParts(row.Text, policy.DefaultSyntaxPolicy())
	if !ok || op != "=" {
		return "", 0, false
	}
	expr, parsed := syntax.ParseDefault(syntax.NewArena(), right)
	if !parsed {
		return "", 0, false
	}
	value, state := syntax.EvaluateConstant(expr, nil, policy.DefaultNamePolicy())
	return left, value.Min, state == syntax.ConstantKnown && value.Constant()
}

func validConditionalRegion(raw string, first uint32, rows []GuardedLine, debug, fullWidth bool) bool {
	if len(rows) == 0 || first == 0 || rows[0].Line >= first || !strings.HasPrefix(rows[0].Text, "@") {
		return false
	}
	type frame struct {
		open, arm      uint32
		last           bool
		known, enabled bool
	}
	var stack []frame
	var prior []bool
	header := rows[0].Line
	locals := make(map[string]bool)
	var n uint32
	cursor := runtimelex.NewLineCursor(raw)
	for text, _, more := cursor.Next(); more; text, _, more = cursor.Next() {
		n++
		if n < header {
			continue
		}
		text = strings.Trim(text, " \t\r\n")
		if text == "" || strings.HasPrefix(text, ";") {
			continue
		}
		if len(rows) == 0 || rows[0].Line != n || text != rows[0].Text {
			return false
		}
		row := rows[0]
		rows = rows[1:]
		if n == first && !strings.HasPrefix(text, "[IF") {
			return false
		}
		if n < first {
			if n == header {
				continue
			}
			if strings.HasPrefix(text, "@") {
				return false
			}
			if strings.HasPrefix(text, "[") && strings.HasSuffix(text, "]") {
				kind, _ := parseGuard(text[1:len(text)-1], fullWidth)
				switch {
				case kind.Opens():
					prior = append(prior, false)
				case kind == runtimelex.DirectiveEndIf && len(prior) != 0:
					prior = prior[:len(prior)-1]
				case kind == runtimelex.DirectiveElse && len(prior) != 0 && !prior[len(prior)-1]:
					prior[len(prior)-1] = true
				case kind == runtimelex.DirectiveElseIf && len(prior) != 0 && !prior[len(prior)-1]:
				default:
					return false
				}
				continue
			}
			if name, ok := strings.CutPrefix(text, "#DIM "); ok && len(prior) == 0 && guardIdentifier(name) {
				locals[name] = true
			}
			continue
		}
		if len(prior) != 0 {
			return false
		}
		if strings.HasPrefix(text, "[") && strings.HasSuffix(text, "]") {
			kind, _ := parseGuard(text[1:len(text)-1], fullWidth)
			switch {
			case kind.Opens():
				known := kind == runtimelex.DirectiveIfDebug || kind == runtimelex.DirectiveIfNDebug
				stack = append(stack, frame{open: n, known: known, enabled: debug == (kind == runtimelex.DirectiveIfDebug)})
			case len(stack) == 0:
				return false
			case kind == runtimelex.DirectiveEndIf:
				stack = stack[:len(stack)-1]
			case kind == runtimelex.DirectiveElse || kind == runtimelex.DirectiveElseIf:
				top := &stack[len(stack)-1]
				if top.last {
					return false
				}
				top.arm++
				top.last = kind == runtimelex.DirectiveElse
				top.known = top.known && top.last
				top.enabled = !top.enabled
			default:
				return false
			}
		} else {
			if len(stack) == 0 {
				return false
			}
			top := stack[len(stack)-1]
			if top.known {
				if row.Active != top.enabled {
					return false
				}
			}
			if (!top.known || top.enabled) && !unconditionalStep(text, locals) && text != "RETURN" {
				return false
			}
		}
		if len(stack) == 0 {
			if len(rows) != 0 || row.OpenLine != 0 || row.Arm != 0 {
				return false
			}
			return true
		}
		top := stack[len(stack)-1]
		if row.OpenLine != top.open || row.Arm != top.arm {
			return false
		}
	}
	return false
}

func parseGuard(text string, fullWidth bool) (runtimelex.DirectiveKind, string) {
	d, ok := runtimelex.ParseDirective(text, fullWidth)
	if !ok {
		return 0, ""
	}
	name := text[d.ArgStart:d.ArgEnd]
	if name != "" && !guardIdentifier(name) {
		return 0, ""
	}
	return d.Kind, name
}

func guardIdentifier(text string) bool {
	if text == "" {
		return false
	}
	for i, c := range text {
		if c != '_' && !(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') && !(i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func plainOutput(command string) bool {
	e := contracts.ExecutionFor(command)
	return e.Operation == contracts.OpPrintPlain && !e.Wait
}

func unconditionalStep(text string, locals map[string]bool) bool {
	command, _, _ := strings.Cut(text, " ")
	if plainOutput(command) {
		return true
	}
	left, right, operator, ok := syntax.StatementAssignmentParts(text, policy.DefaultSyntaxPolicy())
	if !ok || operator != "=" || !locals[left] {
		return false
	}
	value, parsed := syntax.ParseDefault(syntax.NewArena(), right)
	if !parsed {
		return false
	}
	result, state := syntax.EvaluateConstant(value, nil, policy.DefaultNamePolicy())
	return state == syntax.ConstantKnown && result.Constant()
}

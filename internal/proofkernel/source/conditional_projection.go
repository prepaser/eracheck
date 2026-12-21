package source

import (
	"math/bits"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/prepaser/eracheck/internal/runtimelex"
)

// ConditionalFile keeps physical rows separate from the projected IR.
type ConditionalFile struct {
	lines     []string
	fullWidth bool
}

func NewConditionalFile(text string, fullWidth bool) ConditionalFile {
	return ConditionalFile{lines: runtimelex.PhysicalLines(text), fullWidth: fullWidth}
}

// ConditionalNames returns distinct unresolved conditional names in source order.
func ConditionalNames(raws []ConditionalFile) ([]string, bool) {
	known, ok := simpleMacroDefinitions(raws)
	if !ok {
		return nil, false
	}
	names, ok := conditionalNames(raws, known)
	return names, ok && len(names) != 0
}

func conditionalNames(raws []ConditionalFile, known map[string]bool) ([]string, bool) {
	var names []string
	keys := map[string]bool{}
	for _, raw := range raws {
		var seenElse []bool
		for _, text := range raw.lines {
			text = strings.TrimSpace(text)
			if text == "" || strings.HasPrefix(text, ";") {
				continue
			}
			if !strings.HasPrefix(text, "[") || !strings.HasSuffix(text, "]") {
				continue
			}
			kind, name := parseGuard(text[1:len(text)-1], raw.fullWidth)
			switch {
			case kind.Opens():
				seenElse = append(seenElse, false)
			case kind == runtimelex.DirectiveElseIf:
				if len(seenElse) == 0 || seenElse[len(seenElse)-1] {
					return nil, false
				}
			case kind == runtimelex.DirectiveElse:
				if len(seenElse) == 0 || seenElse[len(seenElse)-1] {
					return nil, false
				}
				seenElse[len(seenElse)-1] = true
			case kind == runtimelex.DirectiveEndIf:
				if len(seenElse) == 0 {
					return nil, false
				}
				seenElse = seenElse[:len(seenElse)-1]
			default:
				return nil, false
			}
			if name != "" && !known[name] && !keys[name] {
				keys[name] = true
				names = append(names, name)
			}
		}
		if len(seenElse) != 0 {
			return nil, false
		}
	}
	return names, true
}

func ConditionalGroups(raws []ConditionalFile) ([][]string, bool) {
	known, ok := simpleMacroDefinitions(raws)
	if !ok {
		return nil, false
	}
	// Connect names by file without comparing each new file to every group.
	parent := make(map[string]string)
	find := func(name string) string {
		for parent[name] != name {
			parent[name] = parent[parent[name]]
			name = parent[name]
		}
		return name
	}
	var ordered []string
	for _, raw := range raws {
		names, valid := conditionalNames([]ConditionalFile{raw}, known)
		if !valid {
			return nil, false
		}
		for i, name := range names {
			if _, exists := parent[name]; !exists {
				parent[name] = name
				ordered = append(ordered, name)
			}
			if i != 0 {
				parent[find(name)] = find(names[0])
			}
		}
	}
	// A case-insensitive profile may link spellings across files.
	canonical := make(map[string]string)
	for _, name := range ordered {
		key := strings.ToUpper(name)
		if other, ok := canonical[key]; ok {
			parent[find(name)] = find(other)
		} else {
			canonical[key] = name
		}
	}
	var groups [][]string
	indexes := make(map[string]int)
	for _, name := range ordered {
		key := find(name)
		i, ok := indexes[key]
		if !ok {
			i = len(groups)
			indexes[key] = i
			groups = append(groups, nil)
		}
		groups[i] = append(groups[i], name)
	}
	return groups, len(groups) > 0
}

// ConditionalProjectionFiles identifies the files affected by one complete group.
func ConditionalProjectionFiles(raws []ConditionalFile, choice map[string]bool) ([]bool, bool) {
	groups, ok := ConditionalGroups(raws)
	if !ok || len(choice) == 0 {
		return nil, false
	}
	matched := false
	for _, group := range groups {
		if len(group) != len(choice) {
			continue
		}
		matched = true
		for _, name := range group {
			if _, exists := choice[name]; !exists {
				matched = false
				break
			}
		}
		if matched {
			break
		}
	}
	if !matched {
		return nil, false
	}
	known, _ := simpleMacroDefinitions(raws)
	files := make([]bool, len(raws))
	for i, raw := range raws {
		names, valid := conditionalNames([]ConditionalFile{raw}, known)
		if !valid {
			return nil, false
		}
		for _, name := range names {
			if _, exists := choice[name]; exists {
				files[i] = true
				break
			}
		}
	}
	return files, true
}

func ConditionalAssumptions(raws []ConditionalFile, limit int) ([]map[string]bool, bool) {
	names, ok := ConditionalNames(raws)
	if !ok || limit < 1 || len(names) >= bits.UintSize-1 || 1<<uint(len(names)) > limit {
		return nil, false
	}
	result := make([]map[string]bool, 1<<uint(len(names)))
	for choice := range result {
		result[choice] = make(map[string]bool, len(names))
		for bit, name := range names {
			result[choice][name] = choice&(1<<uint(bit)) != 0
		}
	}
	return result, true
}

// VerifyConditionalProjections authenticates complete choices and each physical selection.
func VerifyConditionalProjections(raws []ConditionalFile, choices []map[string]bool, readers []Reader, debug bool) bool {
	expected, ok := ConditionalAssumptions(raws, len(choices))
	if !ok || len(choices) != len(expected) || len(readers) != len(expected) {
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
		if !VerifyConditionalProjection(raws, choice, readers[i], debug) {
			return false
		}
	}
	return true
}

// VerifyConditionalProjection authenticates one complete conditional selection.
func VerifyConditionalProjection(raws []ConditionalFile, choice map[string]bool, reader Reader, debug bool) bool {
	return VerifyConditionalProjectionWithReplacement(raws, choice, reader, debug, " ")
}

func VerifyConditionalProjectionWithReplacement(raws []ConditionalFile, choice map[string]bool, reader Reader, debug bool, replacement string) bool {
	names, ok := ConditionalNames(raws)
	if !ok || len(choice) != len(names) || reader == nil || reader.FileCount() != len(raws) {
		return false
	}
	for _, name := range names {
		if _, ok := choice[name]; !ok {
			return false
		}
	}
	known, ok := simpleMacroDefinitions(raws)
	if !ok {
		return false
	}
	values := simpleMacroValues(raws)
	for file, raw := range raws {
		if strings.EqualFold(filepath.Ext(reader.FileIdentity(file)), ".erh") {
			if !simpleMacroHeader(raw, reader, file) {
				return false
			}
			continue
		}
		if !verifyConditionalSelection(raw, reader, file, choice, known, values, debug, replacement) {
			return false
		}
	}
	return true
}

// VerifyConditionalGroup checks a complete group and preserves all other files.
func VerifyConditionalGroup(raws []ConditionalFile, choice map[string]bool, original, reader Reader, debug bool, replacement string) bool {
	files, ok := ConditionalProjectionFiles(raws, choice)
	if !ok || original == nil || reader == nil || original.FileCount() != len(raws) || reader.FileCount() != len(raws) {
		return false
	}
	known, ok := simpleMacroDefinitions(raws)
	if !ok {
		return false
	}
	values := simpleMacroValues(raws)
	for file, raw := range raws {
		if original.FileIdentity(file) != reader.FileIdentity(file) {
			return false
		}
		if strings.EqualFold(filepath.Ext(reader.FileIdentity(file)), ".erh") {
			if !simpleMacroHeader(raw, original, file) || !simpleMacroHeader(raw, reader, file) {
				return false
			}
		} else if hasMacroMutation(raw) {
			return false
		}
		if files[file] {
			if !verifyConditionalSelection(raw, reader, file, choice, known, values, debug, replacement) {
				return false
			}
		} else if !equalConditionalFile(original, reader, file) {
			return false
		}
	}
	return true
}

func hasMacroMutation(raw ConditionalFile) bool {
	for _, line := range raw.lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, ";") {
			continue
		}
		line = strings.ToUpper(line)
		if strings.Contains(line, "#DEFINE") || strings.Contains(line, "#UNDEF") {
			return true
		}
	}
	return false
}

func equalConditionalFile(original, reader Reader, file int) bool {
	count := original.FileLineCount(file)
	if count < 0 || count != reader.FileLineCount(file) {
		return false
	}
	for i := range count {
		left, right := original.FileLine(file, i), reader.FileLine(file, i)
		left.ID, right.ID = 0, 0
		if left != right {
			return false
		}
	}
	left, lok := original.(guardedRegionReader)
	right, rok := reader.(guardedRegionReader)
	if lok != rok {
		return false
	}
	if lok {
		if left.FileGuardRegionCount(file) != right.FileGuardRegionCount(file) {
			return false
		}
		for i := range left.FileGuardRegionCount(file) {
			lraw, lregion := left.FileGuardRegion(file, i)
			rraw, rregion := right.FileGuardRegion(file, i)
			if lraw != rraw || !reflect.DeepEqual(lregion, rregion) {
				return false
			}
		}
	}
	return true
}

func verifyConditionalSelection(raw ConditionalFile, reader Reader, file int, choice, known map[string]bool, values map[string]string, debug bool, replacement string) bool {
	type frame struct{ current, taken bool }
	var stack []frame
	if reader.FileLineCount(file) < 0 {
		return false
	}
	lines := make(map[uint32]Line, reader.FileLineCount(file))
	for i := range reader.FileLineCount(file) {
		line := reader.FileLine(file, i)
		if line.Line == 0 || line.EndLine < line.Line || line.ID == 0 {
			return false
		}
		if _, exists := lines[line.Line]; exists {
			return false
		}
		lines[line.Line] = line
	}
	physical := raw.lines
	for index := 0; index < len(physical); index++ {
		number := uint32(index + 1)
		end := number
		text := strings.TrimSpace(physical[index])
		active := len(stack) == 0 || stack[len(stack)-1].current
		if active && text == "{" {
			var joined strings.Builder
			closed := false
			for index++; index < len(physical); index++ {
				part := strings.TrimSpace(physical[index])
				if part == "}" {
					closed = true
					break
				}
				if strings.HasPrefix(part, "{") || strings.HasPrefix(part, "}") || strings.HasPrefix(part, "[") {
					return false
				}
				joined.WriteString(physical[index])
				joined.WriteString(replacement)
			}
			if !closed {
				return false
			}
			end = uint32(index + 1)
			text = strings.TrimSpace(joined.String())
		}
		line, found := lines[number]
		if found && line.EndLine != end {
			return false
		}
		if found {
			delete(lines, number)
		}
		if text == "" || strings.HasPrefix(text, ";") {
			if found && (line.Text != "" && line.Text != text || line.Active && line.Text == "") {
				return false
			}
			continue
		}
		if strings.HasPrefix(text, "#DEFINE") || strings.HasPrefix(text, "#UNDEF") {
			return false
		}
		if strings.HasPrefix(text, "[") && strings.HasSuffix(text, "]") {
			if !found || line.Text != text || line.Active || line.Ambiguous || line.ConditionalDepth != 0 || line.GuardRole != GuardNone {
				return false
			}
			kind, name := parseGuard(text[1:len(text)-1], raw.fullWidth)
			switch {
			case kind.Opens():
				condition := choice[name] || known[name]
				if kind == runtimelex.DirectiveIfDebug {
					condition = debug
				} else if kind == runtimelex.DirectiveIfNDebug {
					condition = !debug
				}
				stack = append(stack, frame{condition, condition})
			case kind == runtimelex.DirectiveElseIf:
				if len(stack) == 0 {
					return false
				}
				top := &stack[len(stack)-1]
				condition := choice[name] || known[name]
				top.current, top.taken = !top.taken && condition, top.taken || condition
			case kind == runtimelex.DirectiveElse:
				if len(stack) == 0 {
					return false
				}
				top := &stack[len(stack)-1]
				top.current, top.taken = !top.taken, true
			case kind == runtimelex.DirectiveEndIf:
				if len(stack) == 0 {
					return false
				}
				stack = stack[:len(stack)-1]
			default:
				return false
			}
			continue
		}
		if active {
			var ok bool
			text, ok = expandSimpleAssignment(text, values)
			if !ok {
				return false
			}
		}
		if !found || line.Text != text || line.Active != active || line.Ambiguous || line.ConditionalDepth != 0 || line.GuardRole != GuardNone {
			return false
		}
	}
	return len(stack) == 0 && len(lines) == 0
}

func simpleMacroDefinitions(raws []ConditionalFile) (map[string]bool, bool) {
	known := make(map[string]bool)
	for _, raw := range raws {
		for _, text := range raw.lines {
			text = strings.TrimSpace(text)
			if !strings.HasPrefix(text, "#") {
				continue
			}
			upper := strings.ToUpper(text)
			if strings.HasPrefix(upper, "#UNDEF") {
				return nil, false
			}
			if !strings.HasPrefix(upper, "#DEFINE") {
				continue
			}
			fields := strings.Fields(text)
			if len(fields) < 3 || fields[0] != "#DEFINE" || !guardIdentifier(fields[1]) || fields[1] != strings.ToUpper(fields[1]) || known[fields[1]] || !simpleMacroExpression(strings.Join(fields[2:], " ")) {
				return nil, false
			}
			known[fields[1]] = true
		}
	}
	return known, true
}

func simpleMacroHeader(raw ConditionalFile, reader Reader, file int) bool {
	// DEFINE directives update the macro environment and are absent from
	// executable IR. DIM declarations retain their physical text and identity.
	rows := reader.FileLineCount(file)
	next := 0
	var number uint32
	for _, text := range raw.lines {
		number++
		text = strings.TrimSpace(text)
		if text == "" || strings.HasPrefix(text, ";") {
			continue
		}
		if strings.HasPrefix(text, "#DEFINE ") || strings.HasPrefix(text, "#DEFINE\t") {
			continue
		}
		command, _, _ := strings.Cut(strings.ReplaceAll(text, "\t", " "), " ")
		if (command != "#DIM" && command != "#DIMS") || next >= rows {
			return false
		}
		row := reader.FileLine(file, next)
		if row.ID == 0 || row.Line != number || row.EndLine != number || !row.Active || row.Ambiguous || row.ConditionalDepth != 0 || row.GuardRole != GuardNone || row.Text != text {
			return false
		}
		next++
	}
	return next == rows
}

func simpleMacroExpression(value string) bool {
	depth := 0
	for _, ch := range value {
		switch {
		case ch >= '0' && ch <= '9', ch >= 'A' && ch <= 'Z', ch >= 'a' && ch <= 'z', ch == '_', strings.ContainsRune(" +-*/%&|^~<>!=", ch):
		case ch == '(':
			depth++
		case ch == ')':
			depth--
			if depth < 0 {
				return false
			}
		default:
			return false
		}
	}
	return depth == 0
}

func simpleMacroValues(raws []ConditionalFile) map[string]string {
	values := make(map[string]string)
	for _, raw := range raws {
		for _, text := range raw.lines {
			if rest, ok := strings.CutPrefix(strings.TrimSpace(text), "#DEFINE"); ok {
				rest = strings.TrimSpace(rest)
				if end := strings.IndexAny(rest, " \t"); end > 0 {
					values[rest[:end]] = strings.TrimSpace(rest[end:])
				}
			}
		}
	}
	return values
}

func expandSimpleAssignment(text string, values map[string]string) (string, bool) {
	if len(values) == 0 || !containsMacroToken(text, values) {
		return text, true
	}
	for _, command := range []string{"PRINTV", "PRINTVL", "IF", "ELSEIF", "SIF", "SELECTCASE", "CASE", "WHILE", "LOOP", "RETURNF", "RETURN", "REPEAT", "SKIPDISP", "ASSERT", "POWER", "SETBIT", "CLEARBIT", "INVERTBIT", "FOR"} {
		prefix := command + " "
		if !strings.HasPrefix(text, prefix) || containsMacroToken(command, values) {
			continue
		}
		budget := 100
		expanded, ok := expandSimpleExpression(text[len(prefix):], values, map[string]bool{}, &budget)
		if !ok {
			return text, !containsMacroToken(text[len(prefix):], values)
		}
		return prefix + expanded, true
	}
	if strings.HasPrefix(text, "PRINTL ") && !strings.ContainsAny(text, "%{\\") && !containsMacroToken("PRINTL", values) {
		return text, true
	}
	left, right, ok := strings.Cut(text, "=")
	base, _, _ := strings.Cut(strings.TrimSpace(left), ":")
	if !ok || !guardIdentifier(base) {
		return text, !containsMacroToken(text, values)
	}
	if containsMacroToken(left, values) {
		return "", false
	}
	budget := 100
	expanded, ok := expandSimpleExpression(right, values, map[string]bool{}, &budget)
	if !ok {
		return text, !containsMacroToken(right, values)
	}
	return left + "=" + expanded, true
}

func containsMacroToken(text string, values map[string]string) bool {
	if len(values) == 0 {
		return false
	}
	for i := 0; i < len(text); {
		ch := text[i]
		if ch != '_' && !(ch >= 'A' && ch <= 'Z') && !(ch >= 'a' && ch <= 'z') {
			i++
			continue
		}
		end := i + 1
		for end < len(text) {
			ch = text[end]
			if ch != '_' && !(ch >= 'A' && ch <= 'Z') && !(ch >= 'a' && ch <= 'z') && !(ch >= '0' && ch <= '9') {
				break
			}
			end++
		}
		if _, found := values[strings.ToUpper(text[i:end])]; found {
			return true
		}
		i = end
	}
	return false
}

func expandSimpleExpression(text string, values map[string]string, expanding map[string]bool, budget *int) (string, bool) {
	var expanded strings.Builder
	for i := 0; i < len(text); {
		ch := text[i]
		if ch == '_' || ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z' {
			end := i + 1
			for end < len(text) {
				ch = text[end]
				if ch != '_' && !(ch >= 'A' && ch <= 'Z') && !(ch >= 'a' && ch <= 'z') && !(ch >= '0' && ch <= '9') {
					break
				}
				end++
			}
			name := text[i:end]
			if value, found := values[name]; found {
				if expanding[name] || *budget == 0 {
					return "", false
				}
				*budget--
				expanding[name] = true
				value, ok := expandSimpleExpression(value, values, expanding, budget)
				delete(expanding, name)
				if !ok {
					return "", false
				}
				expanded.WriteString(value)
			} else {
				if containsMacroToken(name, values) {
					return "", false
				}
				expanded.WriteString(name)
			}
			i = end
			continue
		}
		if !(ch >= '0' && ch <= '9') && !strings.ContainsRune(" +-*/%&|^~<>!=()\t", rune(ch)) {
			return "", false
		}
		expanded.WriteByte(ch)
		i++
	}
	return expanded.String(), true
}

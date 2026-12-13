package frontend

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/model"
)

func MacroDeclaration(line string) (string, string, bool) {
	return MacroDeclarationWithPolicy(line, model.DefaultSyntaxPolicy())
}

func MacroDeclarationWithPolicy(line string, policy model.SyntaxPolicy) (string, string, bool) {
	line, _, _ = model.NormalizeSourceMarkers(line, policy)
	fields := model.NewWhitespaceFieldCursorWithPolicy(line, policy)
	directive, _, _, ok := fields.Next()
	if !ok || !strings.EqualFold(directive, "#DEFINE") {
		return "", "", false
	}
	field, nameStart, _, ok := fields.Next()
	if !ok {
		return "", "", false
	}
	nameEnd := nameStart + macroTokenEnd(field, 0)
	name := line[nameStart:nameEnd]
	if !validMacroName(name) || nameEnd < len(line) && line[nameEnd] == '(' {
		return "", "", false
	}
	value := model.TrimSyntaxSpace(line[nameEnd:], policy)
	if !validMacroReplacement(value, policy, 0) {
		return "", "", false
	}
	return name, value, true
}

func validMacroName(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		if !macroIdentifierRune(r) {
			return false
		}
	}
	return true
}

func validMacroReplacement(value string, policy model.SyntaxPolicy, depth int) bool {
	if depth >= maxFormattedDepth {
		return false
	}
	parentheses, brackets := 0, 0
	for _, atom := range lexMacroAtoms(value, policy, false, true) {
		if atom.trivia || atom.word {
			continue
		}
		text := atom.text
		if text == "" {
			continue
		}
		if text[0] >= '0' && text[0] <= '9' {
			if !model.ValidNativeIntegerLiteral(text) {
				return false
			}
			continue
		}
		if strings.HasPrefix(text, `\@`) {
			for _, span := range formattedExpressionSpansMode(text, policy, true) {
				if !validMacroReplacement(text[span.start:span.end], policy, depth+1) {
					return false
				}
			}
			continue
		}
		if strings.HasPrefix(text, `@"`) {
			end := formattedStringEndMode(text, 0, policy, true)
			if end != len(text)-1 {
				return false
			}
			for _, span := range formattedExpressionSpansMode(text[2:end], policy, true) {
				if !validMacroReplacement(text[2+span.start:2+span.end], policy, depth+1) {
					return false
				}
			}
			continue
		}
		if text[0] == '"' {
			quoted, escaped := true, false
			for i := 1; i < len(text); i++ {
				quoted, escaped = consumeMacroQuote(text[i], quoted, escaped)
			}
			if quoted {
				return false
			}
			continue
		}
		switch text {
		case "(":
			parentheses++
		case ")":
			parentheses--
		case "[":
			brackets++
		case "]":
			brackets--
		case "'", "$", "{", "}":
			return false
		case `\`:
			return false
		}
	}
	return parentheses == 0 && brackets == 0
}

func ExpandMacros(line string, macros map[string]string) (string, bool, bool) {
	return ExpandMacrosWithPolicy(line, macros, model.DefaultSyntaxPolicy())
}

func ExpandMacrosWithPolicy(line string, macros map[string]string, policy model.SyntaxPolicy) (string, bool, bool) {
	if len(macros) == 0 {
		return line, false, false
	}
	result, cyclic, changed, _ := expandMacroTextCount(line, macros, policy, true, maxMacroExpansions)
	return result, cyclic, changed
}

func expandMacrosWithOptions(line string, macros map[string]string, policy model.SyntaxPolicy, ordinalIgnoreCase, commonFold bool, cache map[string][]macroAtom) (string, bool, bool) {
	if len(macros) == 0 {
		return line, false, false
	}
	result, cyclic, changed, _ := expandMacroTextCountWithOptions(line, macros, policy, true, maxMacroExpansions, ordinalIgnoreCase, commonFold, false, cache)
	return result, cyclic, changed
}

func expandMacroTextCount(line string, macros map[string]string, policy model.SyntaxPolicy, protectCommand bool, budget int) (string, bool, bool, int) {
	return expandMacroTextCountWithOptions(line, macros, policy, protectCommand, budget, false, false, false, nil)
}

func expandMacroTextCountWithOptions(line string, macros map[string]string, policy model.SyntaxPolicy, protectCommand bool, budget int, ordinalIgnoreCase, commonFold, preserveSingleQuote bool, cache map[string][]macroAtom) (string, bool, bool, int) {
	protected := 0
	if protectCommand {
		protected = macroCommandSpan(line, policy)
	}
	if cache == nil {
		cache = make(map[string][]macroAtom)
	}
	e := macroExpander{macros: macros, policy: policy, budget: budget, ordinalIgnoreCase: ordinalIgnoreCase, commonFold: commonFold, cache: cache}
	e.out.WriteString(line[:protected])
	e.expand(lexMacroAtoms(line[protected:], policy, preserveSingleQuote, false))
	if e.failed {
		return line, true, false, e.count
	}
	result := e.out.String()
	return result, false, result != line, e.count
}

const maxMacroExpansions = 100

type macroAtom struct {
	text   string
	word   bool
	trivia bool
}

type macroExpander struct {
	macros                        map[string]string
	policy                        model.SyntaxPolicy
	budget, count                 int
	ordinalIgnoreCase, commonFold bool
	cache                         map[string][]macroAtom
	out                           strings.Builder
	last                          string
	gap, boundary, failed         bool
}

func lexMacroAtoms(source string, policy model.SyntaxPolicy, preserveSingleQuote, replacement bool) []macroAtom {
	normalized, _, _ := model.NormalizeSourceMarkers(source, policy)
	var atoms []macroAtom
	for i := 0; i < len(source); {
		start := i
		if source[i] == ';' && !(i+3 <= len(source) && normalized[i:i+3] == "   ") {
			if !replacement {
				atoms = append(atoms, macroAtom{text: source[i:], trivia: true})
			}
			break
		}
		if source[i] == ';' && i+3 <= len(source) && normalized[i:i+3] == "   " {
			atoms = append(atoms, macroAtom{text: source[i : i+3], trivia: true})
			i += 3
			continue
		}
		r, size := utf8.DecodeRuneInString(source[i:])
		if model.IsSyntaxSpaceWithPolicy(r, policy) {
			i += size
			for i < len(source) {
				r, size = utf8.DecodeRuneInString(source[i:])
				if !model.IsSyntaxSpaceWithPolicy(r, policy) {
					break
				}
				i += size
			}
			atoms = append(atoms, macroAtom{text: source[start:i], trivia: true})
			continue
		}
		if preserveSingleQuote && source[i] == '\'' {
			i++
			for i < len(source) && source[i] != ',' {
				i++
			}
			atoms = append(atoms, macroAtom{text: source[start:i]})
			continue
		}
		if replacement && source[i] == '\\' && i+1 < len(source) && source[i+1] == '@' {
			if end := formattedRegionEndMode(source, i, policy, true); end >= 0 {
				i = formattedRegionClose(source, end) + 1
				atoms = append(atoms, macroAtom{text: source[start:i]})
				continue
			}
		}
		if source[i] == '@' && i+1 < len(source) && source[i+1] == '"' {
			if end := formattedStringEndMode(source, i, policy, replacement); end >= 0 {
				i = end + 1
				atoms = append(atoms, macroAtom{text: source[start:i]})
				continue
			}
			i++
		}
		if source[i] == '"' {
			i++
			escaped := false
			for i < len(source) {
				ch := source[i]
				i++
				if escaped {
					escaped = false
				} else if ch == '\\' {
					escaped = true
				} else if ch == '"' {
					break
				}
			}
			atoms = append(atoms, macroAtom{text: source[start:i]})
			continue
		}
		if source[i] >= '0' && source[i] <= '9' {
			i = macroNumberEnd(source, i)
			atoms = append(atoms, macroAtom{text: source[start:i]})
			continue
		}
		if macroIdentifierRune(r) {
			i = macroTokenEnd(source, i+size)
			atoms = append(atoms, macroAtom{text: source[start:i], word: true})
			continue
		}
		i += size
		if i < len(source) && size == 1 {
			switch source[start : i+1] {
			case "==", "!=", "<=", ">=", "&&", "||", "^^", "!&", "!|", "<<", ">>", "<>", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=":
				i++
			}
		}
		atoms = append(atoms, macroAtom{text: source[start:i]})
	}
	return atoms
}

func (e *macroExpander) expand(atoms []macroAtom) {
	for _, atom := range atoms {
		if e.failed {
			return
		}
		if atom.trivia {
			e.out.WriteString(atom.text)
			e.gap = true
			continue
		}
		if atom.word {
			name := atom.text
			if !e.policy.CaseSensitive {
				name = macroNameKey(name, e.ordinalIgnoreCase, e.commonFold)
			}
			if replacement, ok := e.macros[name]; ok {
				e.count++
				if e.count > e.budget {
					e.failed = true
					return
				}
				tokens, ok := e.cache[replacement]
				if !ok {
					tokens = lexMacroAtoms(replacement, e.policy, false, true)
					e.cache[replacement] = tokens
				}
				e.boundary = true
				e.expand(tokens)
				e.boundary = true
				continue
			}
		}
		if e.boundary && !e.gap && macroTokensMerge(e.last, atom.text) {
			e.out.WriteByte(' ')
		}
		e.out.WriteString(atom.text)
		e.last, e.gap, e.boundary = atom.text, false, false
	}
}

func macroNumberEnd(source string, start int) int {
	i, base := start, byte(10)
	if i+1 < len(source) && source[i] == '0' {
		switch source[i+1] {
		case 'x', 'X':
			base, i = 16, i+2
		case 'b', 'B':
			base, i = 2, i+2
		}
	}
	digits := func() {
		for i < len(source) {
			ch := source[i]
			if ch >= utf8.RuneSelf {
				r, size := utf8.DecodeRuneInString(source[i:])
				if r <= '\uffff' && unicode.IsDigit(r) {
					i += size
					continue
				}
			}
			if ch >= '0' && ch <= '9' || base == 16 && (ch >= 'a' && ch <= 'f' || ch >= 'A' && ch <= 'F') {
				i++
				continue
			}
			break
		}
	}
	digits()
	if i < len(source) && (source[i] == 'p' || source[i] == 'P' || source[i] == 'e' || source[i] == 'E') {
		i++
		if i < len(source) && (source[i] == '+' || source[i] == '-') {
			i++
		}
		digits()
	}
	return i
}

func macroTokensMerge(left, right string) bool {
	if left == "" || right == "" {
		return false
	}
	atoms := lexMacroAtoms(left+right, model.DefaultSyntaxPolicy(), false, false)
	return len(atoms) == 0 || atoms[0].text != left
}

func macroNameKey(name string, ordinalIgnoreCase, commonFold bool) string {
	if ordinalIgnoreCase {
		return model.OrdinalIgnoreCaseFold(name)
	}
	if commonFold && model.CommonFoldAmbiguous(name) {
		return name
	}
	return strings.ToUpper(name)
}

func requestUsesOrdinalIgnoreCase(request Request) bool {
	return request.Runtime.Loaded && request.Runtime.IgnoreCase == model.TriEnabled &&
		(request.Runtime.Engine == "emuera-em" || request.Engine == "emuera-em")
}

func requestUsesCommonFold(request Request) bool {
	return request.Runtime.Loaded && request.Runtime.IgnoreCase == model.TriEnabled &&
		(request.Runtime.Engine == "common" || request.Engine == "common")
}

func macroCommandSpan(line string, policy model.SyntaxPolicy) int {
	if hasMacroAssignment(line) {
		return 0
	}
	i := 0
	for i < len(line) {
		r, size := utf8.DecodeRuneInString(line[i:])
		if !model.IsSyntaxSpaceWithPolicy(r, policy) {
			break
		}
		i += size
	}
	if i >= len(line) {
		return i
	}
	r, size := utf8.DecodeRuneInString(line[i:])
	switch r {
	case '@', '$', '#':
		i += size
	case '[':
		i += size
		for i < len(line) {
			r, size = utf8.DecodeRuneInString(line[i:])
			if !model.IsSyntaxSpaceWithPolicy(r, policy) {
				break
			}
			i += size
		}
	}
	for i < len(line) {
		r, size = utf8.DecodeRuneInString(line[i:])
		if !macroIdentifierRune(r) {
			break
		}
		i += size
	}
	return i
}

func hasMacroAssignment(line string) bool {
	quoted, escaped := false, false
	for i := 0; i < len(line); {
		r, size := utf8.DecodeRuneInString(line[i:])
		if quoted {
			if escaped {
				escaped = false
			} else if r == '\\' {
				escaped = true
			} else if r == '"' {
				quoted = false
			}
			i += size
			continue
		}
		if r == '"' {
			quoted = true
			i += size
			continue
		}
		if r == '=' {
			if i > 0 {
				previous, _ := utf8.DecodeLastRuneInString(line[:i])
				if strings.ContainsRune("=!<>", previous) {
					i += size
					continue
				}
			}
			if i+size < len(line) {
				next, _ := utf8.DecodeRuneInString(line[i+size:])
				if next == '=' {
					i += size
					continue
				}
			}
			return true
		}
		i += size
	}
	return false
}

func macroTokenEnd(line string, at int) int {
	for at < len(line) {
		current, size := utf8.DecodeRuneInString(line[at:])
		if !macroIdentifierRune(current) {
			break
		}
		at += size
	}
	return at
}

func consumeMacroQuote(ch byte, quoted, escaped bool) (bool, bool) {
	if escaped {
		return quoted, false
	}
	if ch == '\\' {
		return quoted, true
	}
	if ch == '"' {
		return false, false
	}
	return quoted, false
}

func macroIdentifierRune(r rune) bool {
	return r != 0 && r != '\n' && r != '\r' && !model.IsSyntaxSpace(r) && !model.IsSyntaxPunct(r) &&
		!strings.ContainsRune(".=^~\\;'\"", r)
}

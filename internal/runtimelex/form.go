package runtimelex

import "strings"

type FormKind uint8

const (
	FormLiteral FormKind = iota
	FormNumeric
	FormString
	FormTriple
	FormConditional
)

type FormPart struct {
	Kind       FormKind
	Text       string
	Start, End int
	Choice     *FormChoice
}

type FormChoice struct {
	Yes, No []FormPart
}

type formEnd uint8

const (
	bodyEnd formEnd = iota
	targetEnd
	yesEnd
	noEnd
)

// ParseFormTarget returns the name parts and the byte offset of the argument list.
func ParseFormTarget(source string) ([]FormPart, int, bool) {
	return parseForm(source, 0, targetEnd)
}

func WalkForm(source string, visit func(FormPart) bool) bool {
	_, ok := scanForm(source, 0, bodyEnd, visit)
	return ok
}

func parseForm(source string, start int, end formEnd) ([]FormPart, int, bool) {
	var parts []FormPart
	at, ok := scanForm(source, start, end, func(part FormPart) bool {
		parts = append(parts, part)
		return true
	})
	// The engine trims the outer literal segments before it folds expressions.
	if len(parts) > 0 {
		first, last := &parts[0], &parts[len(parts)-1]
		if first.Kind == FormLiteral {
			first.Text = strings.TrimLeft(first.Text, " \t")
		}
		if last.Kind == FormLiteral {
			last.Text = strings.TrimRight(last.Text, " \t")
		}
	}
	return parts, at, ok
}

func scanForm(source string, start int, end formEnd, visit func(FormPart) bool) (int, bool) {
	literal := start
	flush := func(at int) bool {
		return literal == at || visit(FormPart{Kind: FormLiteral, Start: literal, End: at, Text: formText(source[literal:at])})
	}
	for i := start; i < len(source); {
		at := i
		var part FormPart
		switch source[i] {
		case '\r', '\n', 0:
			return i, false
		case ',', '(', '[', ';':
			if end == targetEnd {
				return i, flush(i)
			}
			i++
			continue
		case '#':
			if end == yesEnd {
				return i, flush(i)
			}
			i++
			continue
		case '\\':
			if i+1 >= len(source) {
				return i, false
			}
			if source[i+1] != '@' {
				i += 2
				continue
			}
			if end == yesEnd || end == noEnd {
				return i, flush(i)
			}
			question := conditionalQuestion(source[i+2:])
			if question < 0 {
				return i, false
			}
			question += i + 2
			yes, stop, ok := parseForm(source, question+1, yesEnd)
			if !ok {
				return i, false
			}
			var no []FormPart
			if source[stop] == '#' {
				no, stop, ok = parseForm(source, stop+1, noEnd)
				if !ok {
					return i, false
				}
			}
			part = FormPart{Kind: FormConditional, Text: source[i+2 : question], Choice: &FormChoice{Yes: yes, No: no}}
			i = stop + 2
		case '{', '%':
			close := formattedFragmentEnd(source, i)
			if close < 0 {
				return i, false
			}
			part.Kind = FormNumeric
			if source[i] == '%' {
				part.Kind = FormString
			}
			part.Text = source[i+1 : close]
			i = close + 1
		case '*', '+', '=', '/', '$':
			if i+2 >= len(source) || source[i+1] != source[i] || source[i+2] != source[i] {
				i++
				continue
			}
			part = FormPart{Kind: FormTriple, Text: source[i : i+3]}
			i += 3
		default:
			i++
			continue
		}
		part.Start, part.End = at, i
		if !flush(at) || !visit(part) {
			return at, false
		}
		literal = i
	}
	return len(source), end != yesEnd && end != noEnd && flush(len(source))
}

func formText(text string) string {
	if !strings.Contains(text, "\\") {
		return text
	}
	var out strings.Builder
	for i := 0; i < len(text); i++ {
		if text[i] != '\\' || i+1 == len(text) {
			out.WriteByte(text[i])
			continue
		}
		i++
		switch text[i] {
		case 's':
			out.WriteByte(' ')
		case 'S':
			out.WriteRune('　')
		case 'n':
			out.WriteByte('\n')
		case 't':
			out.WriteByte('\t')
		default:
			out.WriteByte(text[i])
		}
	}
	return out.String()
}

// A plain string assignment trims only the outer ASCII spaces and tabs.
func PlainFormText(source string) (string, bool) {
	if strings.ContainsAny(source, "\\%{;\r\n\x00\u3000") {
		return "", false
	}
	for _, symbol := range [...]string{"***", "+++", "===", "///", "$$$"} {
		if strings.Contains(source, symbol) {
			return "", false
		}
	}
	return strings.Trim(source, " \t"), true
}

package runtimelex

import (
	"strings"
	"unicode/utf8"
)

type DirectiveKind uint8

const (
	DirectiveIf DirectiveKind = iota + 1
	DirectiveElseIf
	DirectiveElse
	DirectiveEndIf
	DirectiveIfDebug
	DirectiveIfNDebug
)

func (k DirectiveKind) Opens() bool {
	return k == DirectiveIf || k == DirectiveIfDebug || k == DirectiveIfNDebug
}

type Directive struct {
	Kind             DirectiveKind
	ArgStart, ArgEnd int
}

// ParseDirective parses the contents of brackets and returns byte offsets into text.
func ParseDirective(text string, fullWidth bool) (Directive, bool) {
	if fullWidth {
		text = strings.TrimRight(text, " \t　")
	} else {
		text = strings.TrimRight(text, " \t")
	}
	switch text {
	case "IF_DEBUG":
		return Directive{Kind: DirectiveIfDebug}, true
	case "IF_NDEBUG":
		return Directive{Kind: DirectiveIfNDebug}, true
	case "ELSE":
		return Directive{Kind: DirectiveElse}, true
	case "ENDIF":
		return Directive{Kind: DirectiveEndIf}, true
	}
	var kind DirectiveKind
	var n int
	switch {
	case strings.HasPrefix(text, "ELSEIF"):
		kind, n = DirectiveElseIf, len("ELSEIF")
	case strings.HasPrefix(text, "IF"):
		kind, n = DirectiveIf, len("IF")
	default:
		return Directive{}, false
	}
	if n == len(text) {
		return Directive{}, false
	}
	if text[n] == '_' {
		n++
	} else {
		start := n
		for n < len(text) {
			r, size := utf8.DecodeRuneInString(text[n:])
			if r != ' ' && r != '\t' && !(fullWidth && r == '\u3000') {
				break
			}
			n += size
		}
		if n == start {
			return Directive{}, false
		}
	}
	start := n
	for n < len(text) {
		r, size := utf8.DecodeRuneInString(text[n:])
		if r == ' ' || r == '\t' || r == '\u3000' {
			return Directive{}, false
		}
		n += size
	}
	if start == n {
		return Directive{}, false
	}
	return Directive{Kind: kind, ArgStart: start, ArgEnd: n}, true
}

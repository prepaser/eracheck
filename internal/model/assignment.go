package model

import (
	"strings"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/runtimelex"
)

type AssignmentParts struct {
	Start, Equal int
	Operator     string
}

// ParseAssignmentParts finds an unquoted top-level assignment operator.
func ParseAssignmentParts(source string, policy SyntaxPolicy) (AssignmentParts, bool) {
	var quote runtimelex.QuoteState
	depth := 0
	for i := 0; i < len(source); i++ {
		if quote.InQuote() {
			quote.Consume(source, &i)
			continue
		}
		switch source[i] {
		case '"':
			quote.Open(source, i)
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case '=':
			if depth != 0 {
				continue
			}
			if runtimelex.CompatibilityEqual(source, i) {
				left := TrimSyntaxSpace(source[:i], policy)
				base, _, _ := strings.Cut(left, ":")
				if IsVariableIdentifier(base) {
					return AssignmentParts{Start: i, Equal: i + 1, Operator: "="}, true
				}
			}
			start := runtimelex.AssignmentStart(source, i)
			if start < 0 {
				continue
			}
			operator := source[start : i+1]
			if operator == "=" {
				left := strings.TrimRightFunc(source[:start], func(r rune) bool { return IsSyntaxSpaceWithPolicy(r, policy) })
				if strings.HasSuffix(left, "'") {
					return AssignmentParts{}, false
				}
			}
			return AssignmentParts{Start: start, Equal: i, Operator: operator}, true
		}
	}
	return AssignmentParts{}, false
}

type IncrementParts struct {
	Start, End int
	Delta      int8
}

// ParseIncrement returns the target span of a prefix or postfix increment.
func ParseIncrement(source string, policy SyntaxPolicy) (IncrementParts, bool) {
	start, end := 0, len(source)
	for start < end {
		r, size := utf8.DecodeRuneInString(source[start:end])
		if !IsSyntaxSpaceWithPolicy(r, policy) {
			break
		}
		start += size
	}
	for start < end {
		r, size := utf8.DecodeLastRuneInString(source[start:end])
		if !IsSyntaxSpaceWithPolicy(r, policy) {
			break
		}
		end -= size
	}
	if end-start < 2 {
		return IncrementParts{}, false
	}
	var op string
	switch {
	case source[end-2:end] == "++", source[end-2:end] == "--":
		op, end = source[end-2:end], end-2
	case source[start:start+2] == "++", source[start:start+2] == "--":
		op, start = source[start:start+2], start+2
	default:
		return IncrementParts{}, false
	}
	delta := int8(1)
	if op == "--" {
		delta = -1
	}
	return IncrementParts{Start: start, End: end, Delta: delta}, true
}

// Package runtimelex contains source-level readers shared by the frontend and
// the proof verifier. It deliberately has no dependency on either package.
package runtimelex

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Policy describes the part of EraStreamReader that is needed before a
// loader-specific parser can interpret a row.
type Policy struct {
	Replacement      string
	ReplacementKnown bool
	FullSpace        FullSpaceMode
	Markers          MarkerMode
	Debug            bool
	InlineMarkers    bool
}

type MarkerMode uint8

const (
	MarkersNone MarkerMode = iota
	MarkersLegacy
	MarkersModern
	MarkersCommon
)

type FullSpaceMode uint8

const (
	FullSpaceDisabled FullSpaceMode = iota
	FullSpaceEnabled
	FullSpaceUnknown
)

// Line is one logical runtime input line. StartLine and EndLine refer to the
// physical source lines that produced it.
type Line struct {
	Text      string
	StartLine int
	EndLine   int
}

// Result contains the rows read before the source became invalid. Rows before
// a continuation error are complete logical rows and may be consumed by
// loaders whose native behavior keeps already-applied input; callers that
// require a complete source must check Complete.
type Result struct {
	Rows      []Line
	Complete  bool
	Error     *Error
	Ambiguous bool
}

type Error struct {
	Line    int
	Message string
}

// Lines reproduces EraStreamReader's continuation handling for loaders that
// call ReadEnabledLine. Empty and whitespace-only physical lines are ignored.
func Lines(source string, policy Policy) Result {
	if !policy.ReplacementKnown {
		policy.Replacement = " "
	}
	if policy.FullSpace == FullSpaceUnknown {
		return Result{Complete: false, Error: &Error{Line: 1, Message: "full-width whitespace policy is unknown"}}
	}
	replacement := policy.Replacement
	physical := splitLines(source)
	rows := make([]Line, 0, len(physical))
	ambiguous := false
	for index := 0; index < len(physical); index++ {
		raw := physical[index]
		normalized, markerAmbiguous := normalizeMarkers(raw, policy)
		ambiguous = ambiguous || markerAmbiguous
		leading := trimLeading(normalized, policy.FullSpace)
		if leading == "" {
			continue
		}
		if leading[0] == '}' {
			return Result{Rows: rows, Error: &Error{Line: index + 1, Message: "unexpected line-continuation terminator"}, Ambiguous: ambiguous}
		}
		if leading[0] != '{' {
			rows = append(rows, Line{Text: normalized, StartLine: index + 1, EndLine: index + 1})
			continue
		}
		if strings.TrimSpace(raw) != "{" {
			return Result{Rows: rows, Error: &Error{Line: index + 1, Message: "line-continuation starter cannot have trailing text"}, Ambiguous: ambiguous}
		}
		start := index + 1
		var joined strings.Builder
		closed := false
		for index++; index < len(physical); index++ {
			part := physical[index]
			leading := strings.TrimLeftFunc(part, unicode.IsSpace)
			if strings.HasPrefix(leading, "}") {
				if strings.TrimSpace(leading) != "}" {
					return Result{Rows: rows, Error: &Error{Line: index + 1, Message: "line-continuation terminator cannot have trailing text"}, Ambiguous: ambiguous}
				}
				closed = true
				break
			}
			if leading == "{" {
				return Result{Rows: rows, Error: &Error{Line: index + 1, Message: "unexpected line-continuation starter"}, Ambiguous: ambiguous}
			}
			joined.WriteString(part)
			joined.WriteString(replacement)
		}
		if !closed {
			return Result{Rows: rows, Error: &Error{Line: start, Message: "unclosed line-continuation block"}, Ambiguous: ambiguous}
		}
		joinedText, joinedAmbiguous := normalizeMarkers(joined.String(), policy)
		ambiguous = ambiguous || joinedAmbiguous
		rows = append(rows, Line{Text: joinedText, StartLine: start, EndLine: index + 1})
	}
	return Result{Rows: rows, Complete: true, Ambiguous: ambiguous}
}

func normalizeMarkers(source string, policy Policy) (string, bool) {
	if source == "" || policy.Markers == MarkersNone || strings.IndexByte(source, ';') < 0 {
		return source, false
	}
	var out strings.Builder
	out.Grow(len(source))
	quoted, escaped, changed, ambiguous, atStart := false, false, false, false, true
	for i := 0; i < len(source); {
		if quoted {
			out.WriteByte(source[i])
			if escaped {
				escaped = false
			} else if source[i] == '\\' {
				escaped = true
			} else if source[i] == '"' {
				quoted = false
			}
			i++
			continue
		}
		if source[i] == '"' {
			quoted = true
			out.WriteByte(source[i])
			i++
			continue
		}
		if source[i] == ';' && i+3 <= len(source) {
			marker := source[i : i+3]
			if marker == ";!;" || marker == ";#;" || marker == ";^;" {
				if !atStart && !policy.InlineMarkers {
					break
				}
				active := markerActive(marker, policy, atStart)
				if marker == ";^;" && policy.Markers == MarkersCommon && atStart {
					ambiguous = true
				}
				if active {
					out.WriteString("   ")
					changed = true
					i += 3
					continue
				}
				break
			}
			break
		}
		r, size := runeAt(source, i)
		out.WriteString(source[i : i+size])
		if !isSpace(r, policy.FullSpace) {
			atStart = false
		}
		i += size
	}
	if !changed {
		return source, ambiguous
	}
	if out.Len() < len(source) {
		out.WriteString(source[out.Len():])
	}
	return out.String(), ambiguous
}

// NormalizeSourceMarkers applies the reader's marker rules while preserving
// byte positions. It is shared by source-authentication parsers that consume a
// logical row after ReadEnabledLine has run.
func NormalizeSourceMarkers(source string, policy Policy) (string, bool, bool) {
	normalized, ambiguous := normalizeMarkers(source, policy)
	return normalized, ambiguous, normalized != source
}

func markerActive(marker string, policy Policy, atStart bool) bool {
	switch marker {
	case ";!;":
		return true
	case ";#;":
		return policy.Debug
	case ";^;":
		return policy.Markers == MarkersModern && atStart
	default:
		return false
	}
}

func runeAt(source string, at int) (rune, int) {
	return utf8.DecodeRuneInString(source[at:])
}

func isSpace(value rune, fullSpace FullSpaceMode) bool {
	return value == ' ' || value == '\t' || fullSpace == FullSpaceEnabled && value == '　'
}

func trimLeading(source string, fullSpace FullSpaceMode) string {
	if fullSpace == FullSpaceEnabled {
		return strings.TrimLeft(source, " \t　")
	}
	return strings.TrimLeft(source, " \t")
}

func splitLines(source string) []string {
	if source == "" {
		return nil
	}
	lines := make([]string, 0, strings.Count(source, "\n")+1)
	for len(source) > 0 {
		at := strings.IndexAny(source, "\r\n")
		if at < 0 {
			lines = append(lines, source)
			break
		}
		lines = append(lines, source[:at])
		if source[at] == '\r' && at+1 < len(source) && source[at+1] == '\n' {
			source = source[at+2:]
		} else {
			source = source[at+1:]
		}
		if source == "" {
			lines = append(lines, "")
		}
	}
	return lines
}

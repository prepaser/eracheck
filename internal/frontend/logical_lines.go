package frontend

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/model"
)

func continuationLineStart(raw string, policy model.SyntaxPolicy) string {
	for at := 0; at < len(raw); {
		r, size := utf8.DecodeRuneInString(raw[at:])
		if !model.IsSyntaxSpaceWithPolicy(r, policy) {
			return raw[at:]
		}
		at += size
	}
	return ""
}

func LogicalLines(path, source string) ([]model.LogicalLine, []model.DiagnosticCandidate) {
	return LogicalLinesWithReplacementPolicy(path, source, " ", model.DefaultSyntaxPolicy())
}

// LogicalLinesWithReplacement applies the runtime continuation replacement to
// each physical line joined between standalone braces.
func LogicalLinesWithReplacement(path, source, replacement string) ([]model.LogicalLine, []model.DiagnosticCandidate) {
	return LogicalLinesWithReplacementPolicy(path, source, replacement, model.DefaultSyntaxPolicy())
}

func LogicalLinesWithReplacementPolicy(path, source, replacement string, policy model.SyntaxPolicy) ([]model.LogicalLine, []model.DiagnosticCandidate) {
	cursor := NewLineCursor(source)
	lines := make([]model.LogicalLine, 0, strings.Count(source, "\n")+1)
	var candidates []model.DiagnosticCandidate
	add := func(line int, message string) {
		candidates = append(candidates, model.DiagnosticCandidate{
			At: model.Location{File: path, Line: line, Column: 1}, Code: "ERA159", Message: message,
		})
	}
	for {
		raw, line, offset, length, ok := cursor.NextSpan()
		if !ok {
			break
		}
		normalized, _, changed := model.NormalizeLeadingSourceMarkers(raw, policy)
		trimmed := continuationLineStart(normalized, policy)
		switch {
		case strings.HasPrefix(trimmed, "}"):
			add(line, "unexpected line-continuation terminator")
			continue
		case strings.HasPrefix(trimmed, "{"):
			if strings.TrimSpace(raw) != "{" {
				add(line, "line-continuation starter cannot have trailing text")
				continue
			}
			text, endLine, closed, _ := consumeContinuation(&cursor, line, replacement, policy, add)
			if !closed {
				add(line, "unclosed line-continuation block")
			}
			text, _, _ = model.NormalizeLeadingSourceMarkers(text, policy)
			lines = append(lines, model.LogicalLine{Text: text, Line: uint32(line), EndLine: uint32(endLine)})
			continue
		}
		lines = append(lines, model.LogicalLine{
			Text: normalized, Line: uint32(line), EndLine: uint32(line),
			TextRef: func() model.TextRef {
				if changed {
					return model.TextRef{}
				}
				return model.TextRef{Offset: offset, Length: length}
			}(),
		})
	}
	return lines, candidates
}

func consumeContinuation(cursor *LineCursor, start int, replacement string, policy model.SyntaxPolicy, add func(int, string)) (string, int, bool, bool) {
	var joined strings.Builder
	endLine := start
	malformed := false
	for {
		part, line, more := cursor.Next()
		if !more {
			return model.TrimSyntaxSpace(joined.String(), policy), endLine, false, true
		}
		endLine = line
		trimmed := strings.TrimLeftFunc(part, unicode.IsSpace)
		switch {
		case trimmed == "{":
			add(line, "unexpected line-continuation starter")
			malformed = true
		case strings.HasPrefix(trimmed, "}"):
			if strings.TrimSpace(trimmed) != "}" {
				add(line, "line-continuation terminator cannot have trailing text")
				malformed = true
				continue
			}
			return model.TrimSyntaxSpace(joined.String(), policy), endLine, true, malformed
		default:
			joined.WriteString(part)
			joined.WriteString(replacement)
		}
	}
}

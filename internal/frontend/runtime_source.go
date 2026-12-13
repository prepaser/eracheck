package frontend

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

// DecodeForEngine selects the same decoded text used when loading source.
func DecodeForEngine(source []byte, engine string) (string, Encoding, error) {
	engine = strings.ToLower(strings.TrimSpace(engine))
	if engine == "" {
		engine = "common"
	}
	switch engine {
	case "common", "emuera-em", "emuera-1824":
		decoded, err := decodeScript(source, engine)
		return decoded.text, decoded.encoding, err
	default:
		return "", "", fmt.Errorf("unknown engine %q", engine)
	}
}

type runtimeSourceDecode struct {
	text         string
	alternate    string
	encoding     Encoding
	ambiguous    bool
	commentIssue error
}

func decodeRuntimeSourceDetailed(source []byte, engine string) (runtimeSourceDecode, error) {
	decoded, err := decodeRuntimeText(source, engine)
	if err == nil {
		err = nulError(decoded.text, decoded.encoding)
	}
	if err != nil {
		return runtimeSourceDecode{}, err
	}
	return decoded, nil
}

func decodeScript(source []byte, engine string) (runtimeSourceDecode, error) {
	decoded, err := decodeRuntimeText(source, engine)
	if err != nil {
		return runtimeSourceDecode{}, err
	}
	if issue := nulError(decoded.text, decoded.encoding); issue != nil {
		if decoded.ambiguous || !nulOnlyInComments(decoded.text) {
			return runtimeSourceDecode{}, issue
		}
		decoded.commentIssue = issue
	}
	return decoded, nil
}

// A standalone comment cannot supply tokens to the loader. Retain the
// decoded text, including the NUL, for source verification.
func nulOnlyInComments(text string) bool {
	lines, issues := LogicalLinesWithReplacementPolicy("", text, " ", model.SyntaxPolicy{AllowFullWidthSpace: true})
	if len(issues) != 0 {
		return false
	}
	for _, line := range lines {
		if !strings.ContainsRune(line.Text, 0) {
			continue
		}
		s := strings.TrimLeft(line.Text, " \t")
		if line.Line != line.EndLine || !strings.HasPrefix(s, ";") || strings.Contains(s, "[[") {
			return false
		}
		if strings.HasPrefix(s, ";!;") || strings.HasPrefix(s, ";#;") || strings.HasPrefix(s, ";^;") {
			return false
		}
	}
	return true
}

// decodeRuntimeText accepts a source whenever at least one
// supported decoder accepts it. For common analysis, differing valid text is
// retained only as an uncertain source; deriving facts from either runtime's
// interpretation would be unsound.
func decodeRuntimeText(source []byte, engine string) (runtimeSourceDecode, error) {
	engine = strings.ToLower(strings.TrimSpace(engine))
	switch engine {
	case "common":
		modern, modernEncoding, modernErr := decodeText(source)
		legacy, legacyEncoding, legacyErr := decodeRuntimeSource1824(source)
		switch {
		case modernErr != nil && legacyErr != nil:
			return runtimeSourceDecode{}, modernErr
		case modernErr == nil && legacyErr == nil:
			return runtimeSourceDecode{text: modern, alternate: legacy, encoding: modernEncoding, ambiguous: modern != legacy}, nil
		case modernErr == nil:
			return runtimeSourceDecode{text: modern, encoding: modernEncoding, ambiguous: true}, nil
		default:
			return runtimeSourceDecode{text: legacy, encoding: legacyEncoding, ambiguous: true}, nil
		}
	case "emuera-1824":
		text, encoding, err := decodeRuntimeSource1824(source)
		return runtimeSourceDecode{text: text, encoding: encoding}, err
	default:
		text, encoding, err := decodeText(source)
		return runtimeSourceDecode{text: text, encoding: encoding}, err
	}
}

func equivalentDecodedSource(first, second string) bool {
	if first == second {
		return true
	}
	left, right := strings.Split(first, "\n"), strings.Split(second, "\n")
	if len(left) != len(right) {
		return false
	}
	for i, line := range left {
		other := right[i]
		for _, markers := range []model.SourceMarkerMode{model.SourceMarkersModern, model.SourceMarkersLegacy} {
			policy := model.SyntaxPolicy{AllowFullWidthSpace: true, Markers: markers, Debug: true}
			normalized, _, _ := model.NormalizeLeadingSourceMarkers(line, policy)
			trimmed := strings.TrimSpace(normalized)
			if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "}") {
				return false
			}
		}
		if line == other {
			continue
		}
		leftBody, leftComment, leftFound := strings.Cut(line, ";")
		rightBody, rightComment, rightFound := strings.Cut(other, ";")
		if !leftFound || !rightFound || leftBody != rightBody || strings.HasPrefix(leftComment, "!;") || strings.HasPrefix(leftComment, "#;") || strings.HasPrefix(leftComment, "^;") || strings.HasPrefix(rightComment, "!;") || strings.HasPrefix(rightComment, "#;") || strings.HasPrefix(rightComment, "^;") {
			return false
		}
		body := strings.TrimSpace(leftBody)
		if body != "" {
			if strings.ContainsAny(body, "\"'\\") {
				return false
			}
			if _, _, ok := MacroDeclaration(body); !ok {
				for _, markers := range []model.SourceMarkerMode{model.SourceMarkersModern, model.SourceMarkersLegacy} {
					for _, fullWidth := range []bool{false, true} {
						policy := model.SyntaxPolicy{AllowFullWidthSpace: fullWidth, Markers: markers}
						parsed, alternate := model.ParseStatementWithPolicy(line, policy), model.ParseStatementWithPolicy(other, policy)
						if parsed != alternate || parsed.Text != model.TrimSyntaxSpace(leftBody, policy) || parsed.Kind == model.StatementEmpty {
							return false
						}
					}
				}
			}
		}
	}
	return true
}

func decodedOutputDifferences(first, second string) map[uint32]bool {
	if strings.Contains(first, "[[") || strings.Contains(second, "[[") || strings.Contains(strings.ToUpper(first), "#DEFINE") || strings.Contains(strings.ToUpper(second), "#DEFINE") {
		return nil
	}
	left, right := strings.Split(first, "\n"), strings.Split(second, "\n")
	if len(left) != len(right) {
		return nil
	}
	uncertain := make(map[uint32]bool)
	for i, line := range left {
		other := right[i]
		for _, markers := range []model.SourceMarkerMode{model.SourceMarkersModern, model.SourceMarkersLegacy} {
			policy := model.SyntaxPolicy{AllowFullWidthSpace: true, Markers: markers, Debug: true}
			normalized, _, _ := model.NormalizeLeadingSourceMarkers(line, policy)
			trimmed := strings.TrimSpace(normalized)
			if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "}") {
				return nil
			}
		}
		if line == other || equivalentDecodedSource(line, other) {
			continue
		}
		for _, current := range []string{line, other} {
			trimmed := strings.TrimLeft(current, " \t")
			if !strings.HasPrefix(trimmed, "PRINTL ") && !strings.HasPrefix(trimmed, "PRINTL\t") {
				return nil
			}
		}
		uncertain[uint32(i+1)] = true
	}
	if len(uncertain) == 0 {
		return nil
	}
	return uncertain
}

func decodeRuntimeSource1824(source []byte) (string, Encoding, error) {
	if hasUnicodeBOM(source) || asciiSource(source) {
		return decodeText(source)
	}
	text, err := decodeCP932(source)
	return text, CP932, err
}

func hasUnicodeBOM(source []byte) bool {
	return bytes.HasPrefix(source, []byte{0xef, 0xbb, 0xbf}) || bytes.HasPrefix(source, []byte{0xff, 0xfe}) || bytes.HasPrefix(source, []byte{0xfe, 0xff})
}

func asciiSource(source []byte) bool {
	for _, value := range source {
		if value >= 128 {
			return false
		}
	}
	return true
}

package frontend

import (
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/model"
)

// DecodeForEngine selects the same decoded text used when loading source.
func DecodeForEngine(source []byte, engine string) (string, Encoding, error) {
	return DecodeForEngineWithEncoding(source, engine, "auto")
}

func DecodeForEngineWithEncoding(source []byte, engine, encoding string) (string, Encoding, error) {
	engine = strings.ToLower(strings.TrimSpace(engine))
	if engine == "" {
		engine = "common"
	}
	switch engine {
	case "common", "emuera-em", "emuera-1824":
		decoded, err := decodeScript(source, engine, encoding)
		return decoded.text, decoded.encoding, err
	default:
		return "", "", fmt.Errorf("unknown engine %q", engine)
	}
}

type runtimeSourceDecode struct {
	text         string
	alternates   []string
	encodings    []Encoding
	encoding     Encoding
	ambiguous    bool
	commentIssue error
}

func decodeRuntimeSourceDetailed(source []byte, engine string, options ...string) (runtimeSourceDecode, error) {
	decoded, err := decodeRuntimeText(source, engine, options...)
	if err == nil {
		err = nulError(decoded.text, decoded.encoding)
	}
	if err != nil {
		return runtimeSourceDecode{}, err
	}
	return decoded, nil
}

func decodeScript(source []byte, engine string, options ...string) (runtimeSourceDecode, error) {
	decoded, err := decodeRuntimeText(source, engine, options...)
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

func decodeRuntimeText(source []byte, _ string, options ...string) (runtimeSourceDecode, error) {
	mode := ""
	if len(options) != 0 {
		var err error
		mode, err = model.NormalizeEncoding(options[0])
		if err != nil {
			return runtimeSourceDecode{}, err
		}
	}
	if text, enc, err := decodeUnicodeBOM(source); enc != "" || err != nil {
		return runtimeSourceDecode{text: text, encoding: enc, encodings: []Encoding{enc}}, err
	}
	var result runtimeSourceDecode
	auto := mode == "" || mode == "auto"
	if auto || mode == string(UTF8) {
		if utf8.Valid(source) {
			text := string(source)
			result = runtimeSourceDecode{text: text, encoding: UTF8, encodings: []Encoding{UTF8}}
			if auto && !containsNonASCII(text) {
				result.encodings = []Encoding{UTF8, CP932, CP949}
				return result, nil
			}
		} else if !auto {
			return runtimeSourceDecode{}, fmt.Errorf("invalid UTF-8 payload")
		}
	}
	for _, enc := range [...]Encoding{CP932, CP949} {
		if !auto && mode != string(enc) {
			continue
		}
		text, err := decodeLegacy(source, enc)
		if err != nil {
			if !auto {
				return runtimeSourceDecode{}, err
			}
			continue
		}
		result.encodings = append(result.encodings, enc)
		if result.encoding == "" {
			result.text, result.encoding = text, enc
		} else if text != result.text && !slices.Contains(result.alternates, text) {
			result.alternates = append(result.alternates, text)
		}
	}
	if result.encoding == "" {
		return runtimeSourceDecode{}, fmt.Errorf("cannot decode source as UTF-8, CP932 or CP949")
	}
	result.ambiguous = len(result.alternates) != 0
	return result, nil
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

func decodedLocalDifferences(first, second string) map[uint32]bool {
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
		_, tail, leftHeader := simpleFunctionHeader(line)
		_, otherTail, rightHeader := simpleFunctionHeader(other)
		if leftHeader && rightHeader && tail == otherTail {
			uncertain[uint32(i+1)] = true
			continue
		}
		command := ""
		for _, current := range []string{line, other} {
			trimmed := strings.TrimLeft(current, " \t")
			word, _, found := strings.Cut(trimmed, " ")
			if tab := strings.IndexByte(trimmed, '\t'); tab >= 0 && (!found || tab < len(word)) {
				word, found = trimmed[:tab], true
			}
			if !found || (word != "PRINTL" && word != "PRINTV" && word != "PRINTS" && word != "PRINTSINGLEV" && word != "CALL") || command != "" && command != word {
				return nil
			}
			command = word
		}
		uncertain[uint32(i+1)] = true
	}
	if len(uncertain) == 0 {
		return nil
	}
	return uncertain
}

func simpleFunctionHeader(line string) (string, string, bool) {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "@") || len(line) == 1 {
		return "", "", false
	}
	name, tail := line[1:], ""
	if i := strings.IndexByte(name, '('); i >= 0 {
		name, tail = name[:i], name[i:]
	}
	if name == "" {
		return "", "", false
	}
	for _, r := range name {
		if r != '_' && !unicode.IsLetter(r) && !unicode.IsNumber(r) {
			return "", "", false
		}
	}
	if tail != "" {
		if !strings.HasSuffix(tail, ")") {
			return "", "", false
		}
		args := strings.TrimSpace(tail[1 : len(tail)-1])
		if args != "" {
			for arg := range strings.SplitSeq(args, ",") {
				arg = strings.TrimSpace(arg)
				if arg == "" {
					return "", "", false
				}
				for i, r := range arg {
					if r != '_' && !(r >= 'A' && r <= 'Z') && !(r >= 'a' && r <= 'z') && !(i > 0 && r >= '0' && r <= '9') {
						return "", "", false
					}
				}
			}
		}
	}
	return name, tail, true
}

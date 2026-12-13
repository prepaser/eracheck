package eval

import (
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strconv"
	"strings"
	"unicode/utf8"
)

func abstractReplaceLiteral(args []flowvalue.Value) (flowvalue.Value, bool) {
	if len(args) != 3 || args[0].Kind != flowvalue.StringValue || args[1].Kind != flowvalue.StringValue || args[2].Kind != flowvalue.StringValue {
		return flowvalue.Unknown(), false
	}
	pattern := args[1].Text
	if pattern == "" || !validLiteralRegex(args[0].Text, pattern, args[2].Text) || strings.Contains(args[2].Text, "$") {
		return flowvalue.Unknown(), false
	}
	return flowvalue.StringConstant(strings.ReplaceAll(args[0].Text, pattern, args[2].Text)), true
}

func validLiteralRegex(source, pattern, replacement string) bool {
	if !utf8.ValidString(source) || !utf8.ValidString(pattern) || !utf8.ValidString(replacement) {
		return false
	}
	for i := range len(pattern) {
		if pattern[i] < 0x80 && strings.ContainsRune(`\\.+*?()|[]{}^$`, rune(pattern[i])) {
			return false
		}
	}
	return true
}

func abstractAlignmentLiteral(source string) (string, bool) {
	switch strings.TrimSpace(source) {
	case "LEFT", "CENTER", "RIGHT":
		return strings.TrimSpace(source), true
	default:
		return "", false
	}
}

func AbstractAlignmentValue(values flowstate.Reader) (flowvalue.Value, bool) {
	value, ok := values.LookupFact(flowstate.NewFactKey(flowvalue.AbstractAlignmentFact))
	_, lineage := abstractAlignmentLineage(value)
	return value, ok && lineage && value.Kind == flowvalue.StringValue && value.Text != ""
}

func abstractCurrentAlignment(values flowstate.Reader) flowvalue.Value {
	value, ok := AbstractAlignmentValue(values)
	if !ok {
		return flowvalue.Unknown()
	}
	return value
}

func transferAbstractAlignment(statement uint32, source string, out flowstate.Editor) bool {
	out.InvalidateFactFamily(flowstate.FactEngine)
	alignment, ok := abstractAlignmentLiteral(source)
	if !ok {
		return false
	}
	value := flowvalue.WithAbstractDependency(flowvalue.StringConstant(alignment), flowvalue.AbstractSymbolProof, alignmentOrigin(statement, source))
	out.SetFact(flowstate.NewFactKey(flowvalue.AbstractAlignmentFact), value)
	return true
}

func alignmentOrigin(statement uint32, source string) string {
	return "$ALIGNMENT@" + strconv.FormatUint(uint64(statement), 10) + ":" + strconv.Quote(source)
}

type abstractAlignmentOrigin struct {
	statement uint32
	source    string
}

func abstractAlignmentLineage(value flowvalue.Value) (abstractAlignmentOrigin, bool) {
	for _, dependency := range strings.Split(value.Dependencies, "\x1f") {
		if !strings.HasPrefix(dependency, "$ALIGNMENT@") {
			continue
		}
		body := strings.TrimPrefix(dependency, "$ALIGNMENT@")
		statementText, source, ok := strings.Cut(body, ":")
		if !ok {
			continue
		}
		statement, err := strconv.ParseUint(statementText, 10, 32)
		if err != nil {
			continue
		}
		decoded, err := strconv.Unquote(source)
		if err != nil || decoded == "" {
			continue
		}
		return abstractAlignmentOrigin{statement: uint32(statement), source: decoded}, true
	}
	return abstractAlignmentOrigin{}, false
}

func HasAlignmentDependency(dependencies string) bool {
	for _, dependency := range strings.Split(dependencies, "\x1f") {
		if strings.HasPrefix(dependency, "$ALIGNMENT@") {
			return true
		}
	}
	return false
}

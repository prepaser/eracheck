package certificate

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	"encoding/hex"
	"strconv"
	"strings"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

const summaryIndexExpressionMarker = "$INDEXEXPR"

func SummaryIndexExpressionEncoding(arena *flowir.Arena, id model.ExprID) (string, map[string]bool, bool) {
	return encodeSummaryIndexTree(arena, id, 0, SummaryArenaNamePolicy(arena))
}

func SummaryArenaNamePolicy(arena *flowir.Arena) pkpolicy.NamePolicy {
	if arena == nil {
		return pkpolicy.NamePolicy{}
	}
	return arena.ArenaPolicy()
}

func encodeSummaryIndexTree(arena *flowir.Arena, id model.ExprID, depth int, policies ...pkpolicy.NamePolicy) (string, map[string]bool, bool) {
	if depth > 128 || arena == nil || !arena.Contains(id) {
		return "", nil, false
	}
	policy := SummaryArenaNamePolicy(arena)
	if len(policies) != 0 {
		policy = policies[0]
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprInteger:
		return "i" + strconv.Itoa(node.Integer()) + ";", map[string]bool{}, true
	case model.ExprName:
		name, ok := policy.Normalize(pkpolicy.NameVariables, arena.SymbolValue(node.Symbol()))
		if !ok || name == "" || strings.HasPrefix(name, "$") {
			return "", nil, false
		}
		return "n" + strconv.Itoa(len(name)) + ":" + name + ";", map[string]bool{name: true}, true
	case model.ExprBinary:
		op := arena.SymbolValue(node.Symbol())
		if op != "+" && op != "-" && op != "*" {
			return "", nil, false
		}
		left, leftFacts, ok := encodeSummaryIndexTree(arena, node.Left, depth+1, policy)
		if !ok {
			return "", nil, false
		}
		right, rightFacts, ok := encodeSummaryIndexTree(arena, node.Right, depth+1, policy)
		if !ok {
			return "", nil, false
		}
		for name := range rightFacts {
			leftFacts[name] = true
		}
		return "b" + strconv.Itoa(len(op)) + ":" + op + ";(" + left + "," + right + ")", leftFacts, true
	default:
		return "", nil, false
	}
}

func EncodeSummaryIndexExpression(canonical string) string {
	return hex.EncodeToString([]byte(canonical))
}

type summaryIndexExpressionDecoder struct {
	text  string
	pos   int
	depth int
}

func (d *summaryIndexExpressionDecoder) ReadUntil(stop byte) (string, bool) {
	start := d.pos
	for d.pos < len(d.text) && d.text[d.pos] != stop {
		d.pos++
	}
	if d.pos >= len(d.text) {
		return "", false
	}
	value := d.text[start:d.pos]
	d.pos++
	return value, true
}

func summaryReaderIdentifierPolicy(reader flowstate.Reader) pkpolicy.NamePolicy {
	if value, ok := reader.(interface{ IdentifierPolicy() pkpolicy.NamePolicy }); ok {
		return value.IdentifierPolicy()
	}
	return pkpolicy.NamePolicy{Configured: true}
}

func (d *summaryIndexExpressionDecoder) Parse(state flowstate.Reader) (int, map[string]bool, bool) {
	if d.pos >= len(d.text) || d.depth > 128 {
		return 0, nil, false
	}
	d.depth++
	defer func() { d.depth-- }()
	switch d.text[d.pos] {
	case 'i':
		d.pos++
		value, ok := d.ReadUntil(';')
		if !ok {
			return 0, nil, false
		}
		parsed, err := strconv.ParseInt(value, 10, 0)
		return int(parsed), map[string]bool{}, err == nil
	case 'n':
		d.pos++
		length, ok := d.ReadUntil(':')
		if !ok {
			return 0, nil, false
		}
		n, err := strconv.Atoi(length)
		if err != nil || n <= 0 || n >= len(d.text)-d.pos {
			return 0, nil, false
		}
		name := d.text[d.pos : d.pos+n]
		d.pos += n
		if d.pos >= len(d.text) || d.text[d.pos] != ';' || state == nil {
			return 0, nil, false
		}
		d.pos++
		name = flowir.StateName(summaryReaderIdentifierPolicy(state), pkpolicy.NameVariables, name)
		if name == "" {
			return 0, nil, false
		}
		value, found := state.LookupFact(flowstate.NewFactKey(name))
		if !found || !value.IsConstant() {
			return 0, nil, false
		}
		return value.Min, map[string]bool{name: true}, true
	case 'b':
		d.pos++
		length, ok := d.ReadUntil(':')
		if !ok {
			return 0, nil, false
		}
		n, err := strconv.Atoi(length)
		if err != nil || n != 1 || n >= len(d.text)-d.pos {
			return 0, nil, false
		}
		op := d.text[d.pos : d.pos+n]
		d.pos += n
		if d.pos >= len(d.text) || d.text[d.pos] != ';' || (op != "+" && op != "-" && op != "*") {
			return 0, nil, false
		}
		d.pos++
		if d.pos >= len(d.text) || d.text[d.pos] != '(' {
			return 0, nil, false
		}
		d.pos++
		left, leftFacts, ok := d.Parse(state)
		if !ok || d.pos >= len(d.text) || d.text[d.pos] != ',' {
			return 0, nil, false
		}
		d.pos++
		right, rightFacts, ok := d.Parse(state)
		if !ok || d.pos >= len(d.text) || d.text[d.pos] != ')' {
			return 0, nil, false
		}
		d.pos++
		var value int
		switch op {
		case "+":
			value, ok = flowir.AddChecked(left, right)
		case "-":
			value, ok = flowir.SubChecked(left, right)
		case "*":
			value, ok = flowir.MulChecked(left, right)
		}
		if !ok {
			return 0, nil, false
		}
		for name := range rightFacts {
			leftFacts[name] = true
		}
		return value, leftFacts, true
	default:
		return 0, nil, false
	}
}

func ResolveSummaryIndexExpression(encoded string, state flowstate.Reader) (int, map[string]bool, bool) {
	decoded, err := hex.DecodeString(encoded)
	if err != nil || len(decoded) == 0 {
		return 0, nil, false
	}
	parser := summaryIndexExpressionDecoder{text: string(decoded)}
	value, facts, ok := parser.Parse(state)
	return value, facts, ok && parser.pos == len(parser.text)
}

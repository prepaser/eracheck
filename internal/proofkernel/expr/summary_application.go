package expr

import (
	"slices"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func summaryActualEvaluationMatches(c ExprCertificate, proof evidence.SummaryActualProof) bool {
	if c.EvaluationSources == nil || proof.Statement() == 0 || proof.StatementSourceSHA256() == "" {
		return false
	}
	source, ok := c.EvaluationSources.LookupEvaluationSource(proof.Statement())
	return ok && evidence.DigestText(source) == proof.StatementSourceSHA256()
}

const (
	summaryReturnValue      = uint16(1 << 4)
	summaryReturnExpression = uint16(1 << 5)
	summaryDependencies     = uint16(1 << 6)
	summaryPurity           = uint16(1 << 7)
)

func evaluateSummaryCall(summary SummaryCall, args []Value, c ExprCertificate) (Value, bool) {
	return evaluateSummaryCallWithActive(summary, args, c, map[string]bool{})
}

func evaluateSummaryCallWithActive(summary SummaryCall, actuals []Value, c ExprCertificate, active map[string]bool) (Value, bool) {
	if !summary.ValidForProfile(c.Profile) || summary.Name == "" || active[summary.Name] || len(active) >= 128 || len(actuals) > summary.Parameters {
		return Unknown(), false
	}
	for index, argument := range actuals {
		if index >= len(summary.ParameterKinds) || summary.ParameterKinds[index] == UnknownValue ||
			argument.Kind != UnknownValue && argument.Kind != summary.ParameterKinds[index] {
			return Unknown(), false
		}
		if index < len(summary.RefParameters) && summary.RefParameters[index] {
			return Unknown(), false
		}
	}
	args := append([]Value(nil), actuals...)
	for index := len(args); index < summary.Parameters; index++ {
		if index >= len(summary.Optional) || !summary.Optional[index] || index >= len(summary.ParameterDefaults) || summary.ParameterDefaults[index] == "" {
			return Unknown(), false
		}
		arena := syntax.NewArena()
		defaultExpression, parsed := syntax.Parse(arena, summary.ParameterDefaults[index], c.NamePolicy, c.SyntaxPolicy)
		if !parsed {
			return Unknown(), false
		}
		value, state := syntax.EvaluateConstant(defaultExpression, nil, c.NamePolicy)
		if state != syntax.ConstantKnown {
			return Unknown(), false
		}
		args = append(args, value)
	}
	if summary.Proof.State().ReturnKnown && summary.Proof.Fields()&summaryReturnValue != 0 {
		return valueFromProjection(summary.Proof.State().ReturnValue)
	}
	if summary.LiteralZeroReturn && len(actuals) == 1 && actuals[0] == Constant(0) {
		return Constant(0), true
	}
	if summary.Proof.Fields()&(summaryReturnExpression|summaryDependencies|summaryPurity) != (summaryReturnExpression|summaryDependencies|summaryPurity) || !summary.Pure {
		return Unknown(), false
	}
	program := summary.Proof.ReturnProgram().Source()
	if program == "" {
		return Unknown(), false
	}
	arena := syntax.NewArena()
	expression, ok := syntax.Parse(arena, program, c.NamePolicy, c.SyntaxPolicy)
	if !ok {
		return Unknown(), false
	}
	active[summary.Name] = true
	defer delete(active, summary.Name)
	return evaluateSummaryExpression(expression, summary, args, c, active)
}

func evaluateSummaryExpression(expression syntax.Ref, summary SummaryCall, args []Value, c ExprCertificate, active map[string]bool) (Value, bool) {
	if !expression.Valid() {
		return Unknown(), false
	}
	node := expression.Node()
	normalized := ""
	if node.Kind == syntax.Identifier || node.Kind == syntax.Array || node.Kind == syntax.Call {
		namespace := NameVariables
		if node.Kind == syntax.Call {
			namespace = NameFunctions
		}
		var ok bool
		normalized, ok = c.NamePolicy.Normalize(namespace, expression.Symbol())
		if !ok || normalized == "" {
			return Unknown(), false
		}
	}
	eval := func(child syntax.Ref) (Value, bool) {
		return evaluateSummaryExpression(child, summary, args, c, active)
	}
	switch node.Kind {
	case syntax.Integer:
		return Constant(node.Value), true
	case syntax.String:
		return String(expression.Symbol()), true
	case syntax.Identifier:
		if index := summaryParameterIndex(summary, normalized, c.NamePolicy); index >= 0 {
			if index >= len(args) {
				return Unknown(), false
			}
			return args[index], args[index].Tracked()
		}
		if c.Facts != nil && slices.Contains(summary.GlobalDependencies, normalized) {
			fact, ok := c.Facts.Lookup(normalized)
			return fact.Value, ok && fact.Value.Tracked()
		}
	case syntax.Unary:
		value, ok := eval(expression.Child(node.Left))
		return replayUnaryValue(expression.Symbol(), value, ok)
	case syntax.Binary:
		left, ok := eval(expression.Child(node.Left))
		if !ok {
			return Unknown(), false
		}
		if value, done := syntax.ShortCircuit(expression.Symbol(), left); done {
			return value, true
		}
		right, ok := eval(expression.Child(node.Right))
		return replayBinaryValues(expression.Symbol(), left, true, right, ok)
	case syntax.Conditional:
		condition, ok := eval(expression.Child(node.Left))
		if !ok {
			return Unknown(), false
		}
		if condition.Constant() {
			if condition.Min != 0 {
				return eval(expression.Child(node.Right))
			}
			return eval(expression.Child(node.Third))
		}
		left, leftOK := eval(expression.Child(node.Right))
		right, rightOK := eval(expression.Child(node.Third))
		return join(left, right), leftOK && rightOK
	case syntax.Array, syntax.Call:
		values := make([]Value, int(node.Count))
		for index := range values {
			var ok bool
			values[index], ok = eval(expression.Arg(index))
			if !ok {
				return Unknown(), false
			}
		}
		if node.Kind == syntax.Array {
			factName := "$ARRAY:" + normalized
			for _, index := range values {
				if !index.Constant() {
					return Unknown(), false
				}
				factName += ":" + strconv.Itoa(index.Min)
			}
			if index := summaryArrayParameterIndex(summary, factName[len("$ARRAY:"):], c.NamePolicy); index >= 0 {
				if index >= len(args) {
					return Unknown(), false
				}
				return args[index], args[index].Tracked()
			}
			if c.Facts != nil && slices.Contains(summary.GlobalElementDependencies, factName) {
				fact, ok := c.Facts.Lookup(factName)
				return fact.Value, ok && fact.Value.Tracked()
			}
		}
		if certificateBuiltinMethod(c, normalized) {
			contract, exists := certificateMethodContract(c, ExprNode{Symbol: normalized}, values)
			if !exists || contract.Effect != "pure-or-read" || contract.Transfer != "none" {
				return Unknown(), false
			}
			return replayBuiltinCall(c, ExprNode{Symbol: normalized}, values, nil)
		}
		if node.Kind == syntax.Call {
			nested, exists := c.summary(normalized)
			if !exists {
				return Unknown(), false
			}
			return evaluateSummaryCallWithActive(nested, values, c, active)
		}
	}
	return Unknown(), false
}

func summaryParameterIndex(summary SummaryCall, target string, names NamePolicy) int {
	for index, parameter := range summary.Proof.Parameters() {
		if names.Equal(NameVariables, parameter.Target, target) || names.Equal(NameVariables, parameter.Name, target) {
			return index
		}
	}
	return -1
}

func summaryArrayParameterIndex(summary SummaryCall, target string, names NamePolicy) int {
	if index := summaryParameterIndex(summary, target, names); index >= 0 {
		return index
	}
	base := target
	if separator := strings.IndexByte(base, ':'); separator >= 0 {
		base = base[:separator]
	}
	index := -1
	for candidate, parameter := range summary.Proof.Parameters() {
		formal := parameter.Target
		if separator := strings.IndexByte(formal, ':'); separator >= 0 {
			formal = formal[:separator]
		}
		if !names.Equal(NameVariables, formal, base) || candidate >= len(summary.RefParameters) || !summary.RefParameters[candidate] {
			continue
		}
		if index >= 0 {
			return -1
		}
		index = candidate
	}
	return index
}

func replaySummaryApplicationProof(c ExprCertificate, id uint32, node ExprNode, summary SummaryCall, args []Value, proof evidence.SummaryApplicationProof) (Value, bool) {
	if c.SummaryApplications == nil || c.Facts == nil && len(proof.Facts()) != 0 {
		return Unknown(), false
	}
	actuals := append([]Value(nil), args...)
	for index := range actuals {
		if index < len(summary.RefParameters) && summary.RefParameters[index] {
			actuals[index] = Unknown()
		}
	}
	actualProjections := make([]evidence.ValueProjection, len(actuals))
	for index, value := range actuals {
		actualProjections[index] = evidence.ValueProjection{Kind: uint8(value.Kind), Min: value.Min, Max: value.Max, Text: value.Text}
	}
	facts := proof.Facts()
	for _, fact := range facts {
		current, ok := c.Facts.Lookup(fact.Name)
		if !ok || current.Auth != fact.Auth || current.Value.Kind != ValueKind(fact.Value.Kind) || current.Value.Min != fact.Value.Min || current.Value.Max != fact.Value.Max || current.Value.Text != fact.Value.Text {
			return Unknown(), false
		}
	}
	if !proof.Matches(summary.Name, id, evidence.DigestText(c.Source), evidence.DigestText(c.Source), summary.Proof, actualProjections, facts) {
		return Unknown(), false
	}
	if !proof.ResultKnown() {
		return Unknown(), false
	}
	return valueFromProjection(proof.Result())
}

func summaryApplicationNormalCompletion(c ExprCertificate, id uint32, summary SummaryCall, actuals []Value) bool {
	proof, ok := c.SummaryApplications[id]
	if !ok || !proof.Valid() || !proof.NormalCompletion() {
		return false
	}
	values := make([]evidence.ValueProjection, len(actuals))
	for index, value := range actuals {
		values[index] = evidence.ValueProjection{Kind: uint8(value.Kind), Min: value.Min, Max: value.Max, Text: value.Text}
	}
	facts := proof.Facts()
	for _, fact := range facts {
		if c.Facts == nil {
			return false
		}
		current, exists := c.Facts.Lookup(fact.Name)
		if !exists || current.Auth != fact.Auth || current.Value.Kind != ValueKind(fact.Value.Kind) || current.Value.Min != fact.Value.Min || current.Value.Max != fact.Value.Max || current.Value.Text != fact.Value.Text {
			return false
		}
	}
	return proof.Matches(summary.Name, id, evidence.DigestText(c.Source), evidence.DigestText(c.Source), summary.Proof, values, facts)
}

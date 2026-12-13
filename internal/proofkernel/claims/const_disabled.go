package claims

import (
	"crypto/sha256"
	"encoding/hex"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"strings"
	"unicode"
	"unicode/utf8"
)

type ConstDisabledRegion struct {
	Conditions []int
	Nodes      []int
}

type ConstDisabledVerifier struct {
	nodes     []Node
	reachable []bool
	policy    NamePolicy
}

type constDeclaration struct {
	identity string
	value    int
}

type constFactReader struct {
	values map[string]Fact
	policy NamePolicy
}

func (r constFactReader) Lookup(name string) (Fact, bool) {
	name, ok := r.policy.Normalize(NameVariables, name)
	if !ok {
		return Fact{}, false
	}
	fact, ok := r.values[name]
	return fact, ok
}

func VerifyConstDeclaration(evidence proofsource.ConstDeclarationEvidence, policies ...NamePolicy) bool {
	_, ok := authenticateConstDeclaration(evidence, policies...)
	return ok
}

func VerifyConstCondition(source string, certificate ExprCertificate, evidence []proofsource.ConstDeclarationEvidence) (int, bool) {
	declarations, ok := authenticateConstDeclarations(evidence, certificate.NamePolicy)
	if !ok {
		return 0, false
	}
	value, used, ok := verifyConstCondition(source, certificate, declarations)
	return value, ok && sameConstDeclarations(used, declarations)
}

func CertifiesConstDisabledRegion(certificate CFGCertificate, evidence []proofsource.ConstDeclarationEvidence, witness ConstDisabledRegion) bool {
	return CompileConstDisabledVerifier(certificate).Certifies(evidence, witness)
}

func CertifiesConstDisabledRegionWithFailure(certificate CFGCertificate, evidence []proofsource.ConstDeclarationEvidence, witness ConstDisabledRegion) (bool, VerificationFailure) {
	return CompileConstDisabledVerifier(certificate).CertifiesWithFailure(evidence, witness)
}

func CompileConstDisabledVerifier(certificate CFGCertificate) *ConstDisabledVerifier {
	return &ConstDisabledVerifier{
		nodes: engine.AuthenticatedNodes(certificate), reachable: engine.Reachable(certificate), policy: certificate.NamePolicy,
	}
}

func (v *ConstDisabledVerifier) Certifies(evidence []proofsource.ConstDeclarationEvidence, witness ConstDisabledRegion) bool {
	ok, _ := v.CertifiesWithFailure(evidence, witness)
	return ok
}

func (v *ConstDisabledVerifier) CertifiesWithFailure(evidence []proofsource.ConstDeclarationEvidence, witness ConstDisabledRegion) (bool, VerificationFailure) {
	if v == nil || len(witness.Conditions) == 0 || len(witness.Nodes) == 0 {
		return witnessFailure("cfg", "missing-const-witness")
	}
	declarations, ok := authenticateConstDeclarations(evidence, v.policy)
	if !ok {
		return witnessFailure("source", "const-declaration-unverified")
	}
	wanted := make(map[int]bool, len(witness.Nodes))
	for _, index := range witness.Nodes {
		if index < 0 || index >= len(v.reachable) {
			return false, VerificationFailure{Stage: "cfg", Reason: "node-out-of-range", Node: index}
		}
		if v.reachable[index] {
			return false, VerificationFailure{Stage: "cfg", Reason: "node-reachable", Node: index}
		}
		if wanted[index] {
			return false, VerificationFailure{Stage: "cfg", Reason: "duplicate-witness-node", Node: index}
		}
		wanted[index] = true
	}
	covered := make(map[int]bool, len(wanted))
	seenConditions := make(map[int]bool, len(witness.Conditions))
	usedDeclarations := make(map[string]constDeclaration, len(declarations))
	for _, conditionIndex := range witness.Conditions {
		ok, failure := v.coverConditionWithFailure(conditionIndex, declarations, seenConditions, covered, usedDeclarations)
		if !ok {
			return false, failure
		}
	}
	if len(covered) != len(wanted) {
		return witnessFailure("cfg", "covered-set-mismatch")
	}
	if !sameConstDeclarations(usedDeclarations, declarations) {
		return witnessFailure("source", "const-declaration-usage-mismatch")
	}
	for index := range wanted {
		if !covered[index] {
			return false, VerificationFailure{Stage: "cfg", Reason: "uncovered-witness-node", Node: index}
		}
	}
	return true, VerificationFailure{}
}

func (v *ConstDisabledVerifier) coverConditionWithFailure(conditionIndex int, declarations map[string]constDeclaration, seen, covered map[int]bool, used map[string]constDeclaration) (bool, VerificationFailure) {
	if conditionIndex < 0 || conditionIndex >= len(v.nodes) || seen[conditionIndex] || !v.reachable[conditionIndex] {
		if conditionIndex < 0 || conditionIndex >= len(v.nodes) {
			return false, VerificationFailure{Stage: "cfg", Reason: "condition-out-of-range", Node: conditionIndex}
		}
		if seen[conditionIndex] {
			return false, VerificationFailure{Stage: "cfg", Reason: "duplicate-condition", Node: conditionIndex}
		}
		return false, VerificationFailure{Stage: "cfg", Reason: "condition-unreachable", Node: conditionIndex}
	}
	seen[conditionIndex] = true
	condition := v.nodes[conditionIndex]
	value, conditionUsed, ok := verifyConstCondition(condition.Operand(), condition.Condition, declarations)
	if !ok {
		return false, VerificationFailure{Stage: "lineage", Reason: "const-condition-not-certified", Node: conditionIndex}
	}
	if len(conditionUsed) == 0 {
		return false, VerificationFailure{Stage: "lineage", Reason: "const-condition-without-declaration", Node: conditionIndex}
	}
	for name, declaration := range conditionUsed {
		used[name] = declaration
	}
	start, end, ok := engine.LiteralDisabledBounds(v.nodes, conditionIndex, value)
	if !ok {
		return false, VerificationFailure{Stage: "cfg", Reason: "const-condition-bounds-unverified", Node: conditionIndex}
	}
	for index := start; index < end; index++ {
		if !engine.ReportableSourceNode(v.nodes[index]) {
			continue
		}
		if v.reachable[index] {
			return false, VerificationFailure{Stage: "cfg", Reason: "covered-node-reachable", Node: index}
		}
		covered[index] = true
	}
	return true, VerificationFailure{}
}

func authenticateConstDeclarations(evidence []proofsource.ConstDeclarationEvidence, policies ...NamePolicy) (map[string]constDeclaration, bool) {
	policy := defaultNamePolicy()
	if len(policies) != 0 {
		policy = policies[0]
	}
	if len(evidence) == 0 {
		return nil, false
	}
	declarations := make(map[string]constDeclaration, len(evidence))
	identities := make(map[string]bool, len(evidence))
	for _, item := range evidence {
		declaration, ok := authenticateConstDeclaration(item, policy)
		name, nameOK := policy.Normalize(NameVariables, item.Name)
		if !ok || !nameOK || identities[item.Identity] {
			return nil, false
		}
		if _, duplicate := declarations[name]; duplicate {
			return nil, false
		}
		identities[item.Identity] = true
		declarations[name] = declaration
	}
	return declarations, true
}

func authenticateConstDeclaration(evidence proofsource.ConstDeclarationEvidence, policies ...NamePolicy) (constDeclaration, bool) {
	policy := defaultNamePolicy()
	if len(policies) != 0 {
		policy = policies[0]
	}
	digest := sha256.Sum256([]byte(evidence.Source))
	name, value, ok := parseConstDeclaration(evidence.Source, policy)
	expected, expectedOK := policy.Normalize(NameVariables, evidence.Name)
	if strings.TrimSpace(evidence.Identity) == "" || evidence.SHA256 != hex.EncodeToString(digest[:]) ||
		!ok || !expectedOK || expected != name || evidence.Value != value {
		return constDeclaration{}, false
	}
	return constDeclaration{identity: evidence.Identity, value: value}, true
}

func parseConstDeclaration(source string, policies ...NamePolicy) (string, int, bool) {
	policy := defaultNamePolicy()
	if len(policies) != 0 {
		policy = policies[0]
	}
	command, rest := sourceCommand(strings.TrimSpace(source))
	if command != "#DIM" {
		return "", 0, false
	}
	equal := constDeclarationEqual(rest)
	head, initializer := rest, ""
	if equal >= 0 {
		head, initializer = rest[:equal], strings.TrimSpace(rest[equal+1:])
	}
	fields := strings.Fields(head)
	if len(fields) != 2 || key(fields[0]) != "CONST" || !constIdentifier(fields[1]) {
		return "", 0, false
	}
	name, ok := policy.Normalize(NameVariables, fields[1])
	if !ok {
		return "", 0, false
	}
	if equal < 0 {
		return name, 0, true
	}
	if initializer == "" || !constSourceExpression(initializer) {
		return "", 0, false
	}
	value, ok := evalSourceConstantText(initializer)
	return name, value, ok
}

func constDeclarationEqual(source string) int {
	depth, quoted, escaped := 0, false, false
	for i := 0; i < len(source); i++ {
		if constDeclarationEqualAt(source, i, &depth, &quoted, &escaped) {
			return i
		}
	}
	return -1
}

func constDeclarationEqualAt(source string, at int, depth *int, quoted, escaped *bool) bool {
	character := source[at]
	if *quoted {
		*quoted, *escaped = sourceQuotedState(rune(character), *escaped)
		return false
	}
	switch character {
	case '"':
		*quoted = true
	case '(', '[', '{':
		*depth++
	case ')', ']', '}':
		if *depth > 0 {
			*depth--
		}
	}
	return character == '=' && *depth == 0 &&
		(at == 0 || source[at-1] != '=') && (at+1 == len(source) || source[at+1] != '=')
}

func constIdentifier(name string) bool {
	if name == "" || strings.ContainsAny(name, " \t\r\n,=():+-*/%!<>&|?#^~;\"'") {
		return false
	}
	switch key(name) {
	case "CONST", "REF", "DYNAMIC", "STATIC", "GLOBAL", "SAVEDATA", "CHARADATA":
		return false
	}
	first, _ := utf8.DecodeRuneInString(name)
	return first != 0 && first != utf8.RuneError && utf8.ValidString(name) && !unicode.IsDigit(first)
}

func constSourceExpression(source string) bool {
	return withSourceExpression(source, func(expression syntax.Ref) bool {
		return constSourceNode(expression)
	})
}

func constSourceNode(expression syntax.Ref) bool {
	if !expression.Valid() {
		return false
	}
	node := expression.Node()
	switch node.Kind {
	case syntax.Integer, syntax.String:
		return true
	case syntax.Unary:
		return constSourceNode(expression.Child(node.Left))
	case syntax.Binary:
		return constSourceNode(expression.Child(node.Left)) && constSourceNode(expression.Child(node.Right))
	case syntax.Conditional:
		return constSourceNode(expression.Child(node.Left)) && constSourceNode(expression.Child(node.Right)) && constSourceNode(expression.Child(node.Third))
	default:
		return false
	}
}

func verifyConstCondition(source string, certificate ExprCertificate, declarations map[string]constDeclaration) (int, map[string]constDeclaration, bool) {
	if !VerifySourceExpression(source, certificate) {
		return 0, nil, false
	}
	facts := constFactReader{values: make(map[string]Fact), policy: certificate.NamePolicy}
	used := make(map[string]constDeclaration)
	if !authenticateConstExpression(certificate, certificate.Root, declarations, facts, used, map[uint32]bool{}) {
		return 0, nil, false
	}
	certificate.Facts = facts
	value, ok := VerifyCondition(certificate)
	return value, used, ok
}

func authenticateConstExpression(certificate ExprCertificate, id uint32, declarations map[string]constDeclaration, facts constFactReader, used map[string]constDeclaration, visiting map[uint32]bool) bool {
	if id == 0 || int(id) >= len(certificate.Nodes) || visiting[id] {
		return false
	}
	visiting[id] = true
	defer delete(visiting, id)
	node := certificate.Nodes[id]
	child := func(id uint32) bool {
		return authenticateConstExpression(certificate, id, declarations, facts, used, visiting)
	}
	switch node.Kind {
	case ExprInteger:
		return node.Provenance == LiteralProvenance && node.Value.Constant()
	case ExprString:
		return node.Provenance == LiteralProvenance
	case ExprFact:
		return authenticateConstFact(node, declarations, facts, used)
	case ExprUnary:
		return child(node.Left)
	case ExprBinary:
		return child(node.Left) && child(node.Right)
	case ExprConditional:
		return child(node.Left) && child(node.Right) && child(node.Third)
	default:
		return false
	}
}

func authenticateConstFact(node ExprNode, declarations map[string]constDeclaration, facts constFactReader, used map[string]constDeclaration) bool {
	name, ok := facts.policy.Normalize(NameVariables, node.Symbol)
	if !ok {
		return false
	}
	declaration, ok := declarations[name]
	if !ok || node.Provenance != MutableFactProvenance && node.Provenance != ImmutableFactProvenance ||
		!node.Present || node.Value != Constant(declaration.value) {
		return false
	}
	if previous, exists := facts.values[name]; exists && previous.Auth != node.Auth {
		return false
	}
	facts.values[name] = Fact{Value: Constant(declaration.value), Auth: node.Auth}
	if used != nil {
		used[name] = declaration
	}
	return true
}

func sameConstDeclarations(left, right map[string]constDeclaration) bool {
	if len(left) != len(right) {
		return false
	}
	for name, declaration := range left {
		if right[name] != declaration {
			return false
		}
	}
	return true
}

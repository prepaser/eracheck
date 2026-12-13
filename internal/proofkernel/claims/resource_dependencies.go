package claims

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/lineage"
	source2 "github.com/prepaser/eracheck/internal/proofkernel/source"

	proofpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
	"github.com/prepaser/eracheck/internal/proofkernel/xmlproof"
)

type ResultKind = contracts.ResultKind
type StateResultKind = contracts.StateResultKind
type StateResult = contracts.StateResult
type StateResultProfiles = contracts.StateResultProfiles
type StateResults = contracts.StateResults
type Contract = contracts.Contract
type ContractArgument = contracts.ContractArgument
type ContractAvailability = contracts.ContractAvailability
type VerifierContractVariant = contracts.VerifierContractVariant
type VerifierContractKind = contracts.VerifierContractKind

const (
	ResultUnknown ResultKind = contracts.ResultUnknown
	ResultExact   ResultKind = contracts.ResultExact
	ResultBounded ResultKind = contracts.ResultBounded
	ResultVoid    ResultKind = contracts.ResultVoid

	StateResultUnknown StateResultKind = contracts.StateResultUnknown
	StateResultInteger StateResultKind = contracts.StateResultInteger
	StateResultString  StateResultKind = contracts.StateResultString

	VerifierMethodKind  VerifierContractKind = contracts.VerifierMethodKind
	VerifierCommandKind VerifierContractKind = contracts.VerifierCommandKind

	DataTableXMLUnknown = xmlproof.DataTableXMLUnknown
	DataTableXMLValid   = xmlproof.DataTableXMLValid
	DataTableXMLInvalid = xmlproof.DataTableXMLInvalid
)

var VerifierContracts = contracts.VerifierContracts

func LookupVerifierContracts(name string, kind VerifierContractKind) []VerifierContractVariant {
	return contracts.LookupVerifierContracts(name, kind)
}

func ApplicableVerifierContracts(name string, kind VerifierContractKind, profile EngineProfile, arity int, actualTypes []string) []VerifierContractVariant {
	return contracts.ApplicableVerifierContracts(name, kind, profile, arity, actualTypes)
}

func JoinVerifierContracts(variants []VerifierContractVariant) (Contract, bool) {
	return contracts.JoinVerifierContracts(variants)
}

func verifierContractForCall(name string, kind VerifierContractKind, profile EngineProfile, arity int) (Contract, bool) {
	return contracts.VerifierContractForCall(name, kind, profile, arity)
}

func verifierMethodMetadata(name string) (Contract, bool) {
	return contracts.VerifierMethodMetadata(name)
}

func verifierCommandMetadata(name string) (Contract, bool) {
	return contracts.VerifierCommandMetadata(name)
}

func definitelyInvalidBuiltinCallWithState(name string, args []Value, profile EngineProfile, lookup func(string, string) (Value, bool), matrix func(int) (bool, bool), fontSizes ...int) bool {
	return expr.DefinitelyInvalidBuiltinCallWithState(name, args, profile, lookup, matrix, fontSizes...)
}

func validArity(minimum, maximum, count int) bool {
	return count >= minimum && (maximum < 0 || count <= maximum)
}

type DataTableXMLValidation = xmlproof.DataTableXMLValidation
type ResourceFactLineageWitness = lineage.ResourceFactLineageWitness
type ResourceFactEdgeTransition = lineage.ResourceFactEdgeTransition

func ValidateDataTableFromXML(key, schema, data string) DataTableXMLValidation {
	return xmlproof.ValidateDataTableFromXML(key, schema, data)
}

func resourceUnknown() Value { return value.Unknown() }

func SpriteResourceKey(input string, profile EngineProfile) (string, bool) {
	return proofpolicy.SpriteResourceKey(input, profile)
}

func sourceDigest(source string) string { return source2.TextDigest(source) }

func sourceCommandWithPolicy(source string, syntaxPolicy SyntaxPolicy) (string, string) {
	return cfg.CommandWithPolicy(source, syntaxPolicy)
}

func summarySourceAssignmentParts(source string) (string, string, string, bool) {
	return syntax.AssignmentParts(source, proofpolicy.DefaultSyntaxPolicy())
}

func sourceCallNamesRaw(source string) []string {
	return syntax.CallNamesRaw(source, proofpolicy.DefaultSyntaxPolicy())
}

func withSourceExpressionNamePolicy(source string, names NamePolicy, syntaxPolicy SyntaxPolicy, use func(syntax.Ref) bool) bool {
	arena := syntax.NewArena()
	expression, ok := syntax.Parse(arena, strings.TrimSpace(source), names, syntaxPolicy)
	return ok && use(expression)
}

func runtimeFactLiteral(source string) (Value, bool) {
	var result Value
	ok := withSourceExpressionNamePolicy(source, defaultNamePolicy(), proofpolicy.DefaultSyntaxPolicy(), func(expression syntax.Ref) bool {
		value, state := syntax.EvaluateConstant(expression, nil, defaultNamePolicy())
		result = value
		return state == syntax.ConstantKnown && (value.Constant() || value.Kind == StringValue)
	})
	return result, ok
}

func runtimeFactConservativeCFG(certificate CFGCertificate) CFGCertificate {
	nodes := append([]Node(nil), certificate.Nodes...)
	for index := range nodes {
		nodes[index].Condition = ExprCertificate{}
		nodes[index].DynamicTarget = false
		nodes[index].FormTarget = nil
		nodes[index].Target = ""
	}
	return CFGCertificate{
		Nodes: nodes, FunctionIdentity: certificate.FunctionIdentity,
		NamePolicy: certificate.NamePolicy, SyntaxPolicy: certificate.SyntaxPolicy,
		Profile: certificate.Profile, Authority: certificate.Authority,
	}
}

func sourceContainsEvaluatedFormat(source string) bool {
	for i := 0; i < len(source); i++ {
		if !strings.HasPrefix(source[i:], `@"`) {
			continue
		}
		for i += 2; i < len(source); i++ {
			switch source[i] {
			case '*', '+', '=', '/', '$':
				if i+2 < len(source) && source[i+1] == source[i] && source[i+2] == source[i] {
					return true
				}
			case '\\':
				if i+1 >= len(source) {
					return true
				}
				if source[i+1] == '@' {
					return true
				}
				i++
			case '"':
				goto next
			case '{', '%':
				return true
			case '\r', '\n', 0:
				return true
			}
		}
		return true
	next:
	}
	return false
}

func RuntimeStatementEvaluatesSource(source string) bool {
	return lineage.RuntimeStatementEvaluatesSource(source)
}

func ResourceSourcePreservesFamily(source, family string, policy NamePolicy, syntaxPolicy SyntaxPolicy, authority *CFGAuthority, profiles ...EngineProfile) bool {
	return lineage.ResourceSourcePreservesFamily(source, family, policy, syntaxPolicy, authority, profiles...)
}

func VerifyResourceFactLineage(witness ResourceFactLineageWitness) bool {
	return lineage.VerifyResourceFactLineage(witness)
}

func resourceMetadataLine(source string) bool {
	return source == "" || strings.HasPrefix(source, ";") || strings.HasPrefix(source, "@") ||
		strings.HasPrefix(source, "$") || strings.HasPrefix(source, "#")
}

func runtimePlainPrint(command string) bool {
	if !strings.HasPrefix(command, "PRINT") {
		return false
	}
	switch strings.TrimPrefix(command, "PRINT") {
	case "", "L", "W", "K", "KL", "KW", "D", "DL", "DW", "C", "LC", "CK", "LCK", "CD", "LCD", "PLAIN":
		return true
	default:
		return false
	}
}

func runtimeFactStructuralCommand(command string) bool {
	switch command {
	case "IF", "ELSEIF", "ELSE", "ENDIF", "SIF", "SELECTCASE", "CASE", "CASEELSE", "ENDSELECT", "CATCH", "ENDCATCH", "BREAK", "CONTINUE":
		return true
	default:
		return false
	}
}

func runtimeMutationCallExpression(source string) (string, []string, bool) {
	open := strings.IndexByte(source, '(')
	if open <= 0 || !strings.HasSuffix(strings.TrimSpace(source), ")") {
		return "", nil, false
	}
	head := strings.TrimSpace(source[:open])
	if !runtimeMutationValidCallHead(head) {
		return "", nil, false
	}
	name := key(head)
	close, ok := runtimeMutationClosingParen(source, open)
	if !ok || strings.TrimSpace(source[close+1:]) != "" {
		return "", nil, false
	}
	arguments, ok := runtimeMutationArguments(source[open+1 : close])
	return name, arguments, ok
}

func runtimeMutationValidCallHead(head string) bool {
	return head != "" && (head[0] < '0' || head[0] > '9') && !strings.ContainsAny(head, "+-*/%=!<>&|^~ \u3000\t\"(){}[],.:\\@$#?;'")
}

func runtimeMutationClosingParen(source string, open int) (int, bool) {
	depth := 0
	var quote runtimeMutationQuoteState
	for index := open; index < len(source); index++ {
		character := source[index]
		if quote.consume(character) {
			continue
		}
		switch character {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return index, true
			}
			if depth < 0 {
				return 0, false
			}
		}
	}
	return 0, false
}

func runtimeMutationArguments(source string) ([]string, bool) {
	if strings.TrimSpace(source) == "" {
		return nil, true
	}
	var out []string
	start, depth := 0, 0
	var quote runtimeMutationQuoteState
	for index := 0; index < len(source); index++ {
		character := source[index]
		if quote.consume(character) {
			continue
		}
		split, valid := runtimeMutationArgumentDelimiter(character, &depth)
		if !valid {
			return nil, false
		}
		if split {
			argument := strings.TrimSpace(source[start:index])
			if argument == "" {
				return nil, false
			}
			out, start = append(out, argument), index+1
		}
	}
	if quote.quoted || depth != 0 {
		return nil, false
	}
	last := strings.TrimSpace(source[start:])
	if last == "" {
		return nil, false
	}
	return append(out, last), true
}

type runtimeMutationQuoteState struct {
	quoted  bool
	escaped bool
}

func (state *runtimeMutationQuoteState) consume(character byte) bool {
	if !state.quoted {
		if character != '"' {
			return false
		}
		state.quoted = true
		return true
	}
	if state.escaped {
		state.escaped = false
		return true
	}
	switch character {
	case '\\':
		state.escaped = true
	case '"':
		state.quoted = false
	}
	return true
}

func runtimeMutationArgumentDelimiter(character byte, depth *int) (split, valid bool) {
	switch character {
	case '(', '[', '{':
		*depth++
	case ')', ']', '}':
		if *depth == 0 {
			return false, false
		}
		*depth--
	case ',':
		return *depth == 0, true
	}
	return false, true
}

func runtimeMutationExactInteger(expression syntax.Ref) (int, bool) {
	node := expression.Node()
	if node.Kind == syntax.Integer {
		return node.Value, true
	}
	operator := expression.Symbol()
	if node.Kind != syntax.Unary || operator != "-" && operator != "+" {
		return 0, false
	}
	value, ok := runtimeMutationExactInteger(expression.Child(node.Left))
	if !ok || operator != "-" {
		return value, ok
	}
	if value == -value && value != 0 {
		return 0, false
	}
	return -value, true
}

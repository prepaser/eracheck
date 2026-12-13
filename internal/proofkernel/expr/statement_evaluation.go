package expr

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type StatementEvaluationWitness struct {
	Statement    uint32
	SourceDigest string
	Operand      int
	Start, End   int
}

func BindStatementEvaluation(c ExprCertificate, statement uint32) (StatementEvaluationWitness, bool) {
	if c.EvaluationSources == nil || statement == 0 {
		return StatementEvaluationWitness{}, false
	}
	text, ok := c.EvaluationSources.LookupEvaluationSource(statement)
	if !ok || text == "" {
		return StatementEvaluationWitness{}, false
	}
	command, _ := cfg.CommandWithPolicy(syntax.TrimSpace(text, c.SyntaxPolicy), c.SyntaxPolicy)
	if command == "ADDSPCHARA" {
		enabled, known := authenticatedSPCharacters(c)
		if !known || !enabled {
			return StatementEvaluationWitness{}, false
		}
	}
	operands, ok := StatementEvaluationOperands(text, c.Profile, c.SyntaxPolicy)
	if !ok {
		return StatementEvaluationWitness{}, false
	}
	witness := StatementEvaluationWitness{Statement: statement, SourceDigest: source.TextDigest(text), Operand: -1}
	calls, offset := 0, 0
	for index, operand := range operands {
		start := strings.Index(text[offset:], operand)
		if start < 0 {
			return StatementEvaluationWitness{}, false
		}
		start += offset
		offset = start + len(operand)
		ref, ok := syntax.Parse(syntax.NewArena(), operand, c.NamePolicy, c.SyntaxPolicy)
		if !ok {
			return StatementEvaluationWitness{}, false
		}
		calls += statementCallCount(ref)
		if containsCertificateExpression(ref, c) {
			if witness.Operand >= 0 {
				return StatementEvaluationWitness{}, false
			}
			witness.Operand, witness.Start, witness.End = index, start, offset
		}
	}
	return witness, witness.Operand >= 0 && calls == 1
}

func statementChildren(ref syntax.Ref) []syntax.Ref {
	if !ref.Valid() {
		return nil
	}
	n := ref.Node()
	switch n.Kind {
	case syntax.Unary:
		return []syntax.Ref{ref.Child(n.Left)}
	case syntax.Binary:
		return []syntax.Ref{ref.Child(n.Left), ref.Child(n.Right)}
	case syntax.Conditional:
		return []syntax.Ref{ref.Child(n.Left), ref.Child(n.Right), ref.Child(n.Third)}
	case syntax.Array, syntax.Call:
		children := make([]syntax.Ref, int(n.Count))
		for i := range children {
			children[i] = ref.Arg(i)
		}
		return children
	}
	return nil
}

func statementCallCount(ref syntax.Ref) int {
	count := 0
	if ref.Node().Kind == syntax.Call {
		count++
	}
	for _, child := range statementChildren(ref) {
		count += statementCallCount(child)
	}
	return count
}

func containsCertificateExpression(ref syntax.Ref, c ExprCertificate) bool {
	if matchSourceExpressionRef(ref, c, c.Root, map[uint32]bool{}) {
		return true
	}
	for _, child := range statementChildren(ref) {
		if containsCertificateExpression(child, c) {
			return true
		}
	}
	return false
}

func StatementEvaluationOperands(text string, profile value.EngineProfile, syntaxPolicy policy.SyntaxPolicy) ([]string, bool) {
	if left, right, operator, ok := syntax.AssignmentParts(text, syntaxPolicy); ok {
		switch operator {
		case "=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=":
			return []string{left, right}, true
		default:
			return nil, false
		}
	}
	command, rest := cfg.CommandWithPolicy(syntax.TrimSpace(text, syntaxPolicy), syntaxPolicy)
	switch command {
	case "IF", "ELSEIF", "SIF", "WHILE", "RETURNF":
		return []string{rest}, rest != ""
	}
	operands, ok := syntax.SplitTopLevel(rest)
	if !ok {
		return nil, false
	}
	contract, ok := contracts.VerifierCommandContract(command, profile, len(operands))
	return operands, ok && contract.Disposition == "modeled" && contract.ArgumentPolicy == "eager"
}

func VerifyStatementEvaluation(c ExprCertificate, witness *StatementEvaluationWitness) bool {
	if witness == nil {
		return false
	}
	expected, ok := BindStatementEvaluation(c, witness.Statement)
	return ok && expected == *witness
}

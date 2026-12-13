package lineage

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
)

type AlignmentLineageWitness struct {
	CFG       CFGCertificate
	Node      int
	Value     Value
	Statement uint32
}

type AlignmentCapability struct {
	value          Value
	digest         [32]byte
	node           int
	source         string
	profile        EngineProfile
	nameRevision   string
	syntaxRevision string
	valid          bool
}

func (c AlignmentCapability) Value() (Value, bool) {
	return c.value, c.valid
}

func (c AlignmentCapability) Binding() ([32]byte, int, bool) {
	return c.digest, c.node, c.valid
}

// BindAlignment seals a verified lineage capability into the opaque evidence
// consumed by expression replay. The certificate context is copied into the
// evidence proof, so a proof cannot be reused under another source or policy.
func BindAlignment(certificate *pkexpr.ExprCertificate, witness AlignmentLineageWitness) (*evidence.AlignmentProof, bool) {
	if certificate == nil || certificate.Profile != witness.CFG.Profile ||
		certificate.NamePolicy.Revision() != witness.CFG.NamePolicy.Revision() ||
		certificate.SyntaxPolicy.Revision() != witness.CFG.SyntaxPolicy.Revision() {
		return nil, false
	}
	capability, ok := VerifyAlignmentLineageCapability(witness)
	if !ok {
		return nil, false
	}
	return bindAlignmentCapability(certificate, capability, witness.CFG, witness.Statement)
}

func BindAlignmentCapabilityForCFG(certificate *pkexpr.ExprCertificate, capability AlignmentCapability, cfg CFGCertificate, statement uint32) (*evidence.AlignmentProof, bool) {
	return bindAlignmentCapability(certificate, capability, cfg, statement)
}

func bindAlignmentCapability(certificate *pkexpr.ExprCertificate, capability AlignmentCapability, cfg CFGCertificate, statement uint32) (*evidence.AlignmentProof, bool) {
	if certificate == nil || len(cfg.Nodes) == 0 {
		return nil, false
	}
	digest, node, valid := capability.Binding()
	value, valueOK := capability.Value()
	if !valid || !valueOK || node < 0 || certificate.Source == "" || capability.profile != certificate.Profile ||
		capability.nameRevision != certificate.NamePolicy.Revision() || capability.syntaxRevision != certificate.SyntaxPolicy.Revision() ||
		statement == 0 || certificate.EvaluationSources == nil {
		return nil, false
	}
	statementSource, ok := certificate.EvaluationSources.LookupEvaluationSource(statement)
	if !ok || statementSource != capability.source {
		return nil, false
	}
	current, ok := VerifyAlignmentLineageCapability(AlignmentLineageWitness{CFG: cfg, Node: node, Value: value, Statement: statement})
	if !ok || current.digest != capability.digest || current.source != capability.source || current.profile != capability.profile ||
		current.nameRevision != capability.nameRevision || current.syntaxRevision != capability.syntaxRevision {
		return nil, false
	}
	topology := evidence.DigestText(certificate.Source + ":" + strconv.Itoa(node) + ":" + hex.EncodeToString(digest[:]))
	evidenceCFG, ok := evidence.IssueCFGProof(evidence.CFGProofInput{
		FunctionIdentity: "expression", SourceSHA256: evidence.DigestText(certificate.Source),
		PolicyRevision: certificate.NamePolicy.Revision(), SyntaxRevision: certificate.SyntaxPolicy.Revision(),
		Profile: uint8(certificate.Profile), NodeCount: len(certificate.Nodes), TopologySHA256: topology,
	})
	if !ok {
		return nil, false
	}
	proof, ok := evidence.IssueAlignmentProof(evidence.AlignmentProofInput{
		CFGProof: evidenceCFG, Node: node, Statement: statement, ValueSHA256: evidence.DigestText(value.Text),
		SourceSHA256: evidence.DigestText(certificate.Source), StatementSourceSHA256: evidence.DigestText(statementSource),
		Value: evidence.ValueProjection{Kind: uint8(value.Kind), Min: value.Min, Max: value.Max, Text: value.Text},
	})
	if !ok {
		return nil, false
	}
	return &proof, true
}

// VerifyAlignmentLineage proves that every path reaching Node has established
// the same explicit alignment and has not crossed a state-changing barrier.
func VerifyAlignmentLineage(w AlignmentLineageWitness) bool {
	_, ok := VerifyAlignmentLineageCapability(w)
	return ok
}

func VerifyAlignmentLineageCapability(w AlignmentLineageWitness) (AlignmentCapability, bool) {
	if w.Node < 0 || w.Node >= len(w.CFG.Nodes) || w.Value.Kind != StringValue {
		return AlignmentCapability{}, false
	}
	wanted, ok := ExplicitAlignment(w.Value.Text)
	if !ok {
		return AlignmentCapability{}, false
	}
	certificate := runtimeFactConservativeCFG(w.CFG)
	compiled := Compile(certificate)
	if compiled == nil {
		return AlignmentCapability{}, false
	}
	reachable := compiled.Reachable(nil)
	if w.Node >= len(reachable) || !reachable[w.Node] {
		return AlignmentCapability{}, false
	}
	visiting := map[int]bool{}
	verified := map[int]bool{}
	reverse := &cfgPredecessorIndex{}
	var visit func(int) bool
	visit = func(node int) bool {
		if !reachable[node] {
			return false
		}
		if verified[node] {
			return true
		}
		if visiting[node] {
			return false
		}
		visiting[node] = true
		defer delete(visiting, node)
		command, rest := sourceCommand(certificate.Nodes[node].Source)
		if command == "ALIGNMENT" {
			alignment, valid := ExplicitAlignment(rest)
			if !valid || alignment != wanted {
				return false
			}
			verified[node] = true
			return true
		}
		if alignmentLineageBarrier(command) || alignmentSourceHasUnknownEvaluation(command, rest) {
			return false
		}
		predecessors := reverse.list(compiled, node, reachable)
		if len(predecessors) == 0 {
			return false
		}
		for _, raw := range predecessors {
			if !visit(int(raw)) {
				return false
			}
		}
		verified[node] = true
		return true
	}
	if !visit(w.Node) {
		return AlignmentCapability{}, false
	}
	digest := sha256.Sum256(alignmentLineageSource(w.CFG, w.Node))
	return AlignmentCapability{value: w.Value, digest: digest, node: w.Node, source: w.CFG.Nodes[w.Node].Source,
		profile: w.CFG.Profile, nameRevision: w.CFG.NamePolicy.Revision(), syntaxRevision: w.CFG.SyntaxPolicy.Revision(), valid: true}, true
}

func alignmentLineageSource(certificate CFGCertificate, node int) []byte {
	var source strings.Builder
	for index, item := range certificate.Nodes {
		source.WriteString(strings.TrimSpace(item.Source))
		source.WriteByte('\x1f')
		if index == node {
			source.WriteByte(1)
		} else {
			source.WriteByte(0)
		}
	}
	return []byte(source.String())
}

func alignmentLineageBarrier(command string) bool {
	command = strings.ToUpper(command)
	if strings.HasPrefix(command, "@") || strings.HasPrefix(command, "$") {
		return false
	}
	switch command {
	case "#DIM", "#DIMS", "#FUNCTION", "#ENDFUNCTION", "#LOCALSIZE":
		return false
	case "", "IF", "ELSEIF", "ELSE", "ENDIF", "SIF", "SELECTCASE", "CASE", "CASEELSE", "ENDSELECT",
		"FOR", "NEXT", "WHILE", "WEND", "DO", "LOOP", "REPEAT", "REND", "BREAK", "CONTINUE",
		"CATCH", "ENDCATCH", "RETURN", "RETURNF":
		return false
	default:
		return true
	}
}

func alignmentSourceHasUnknownEvaluation(command, rest string) bool {
	switch strings.ToUpper(command) {
	case "IF", "ELSEIF", "SIF", "WHILE", "REPEAT", "LOOP", "SELECTCASE", "FOR", "CASE", "RETURNF":
		return !withSourceExpression(rest, alignmentExpressionDoesNotWrite)
	default:
		return false
	}
}

func alignmentExpressionDoesNotWrite(expression summaryExprRef) bool {
	if !expression.valid() {
		return false
	}
	node := expression.node()
	switch node.kind {
	case sourceInteger, sourceString, sourceIdentifier:
		return true
	case sourceCall:
		return key(expression.symbol()) == "CURRENTALIGN" && node.count == 0
	case sourceUnary:
		return alignmentExpressionDoesNotWrite(expression.child(node.left))
	case sourceBinary:
		return alignmentExpressionDoesNotWrite(expression.child(node.left)) && alignmentExpressionDoesNotWrite(expression.child(node.right))
	case sourceConditional:
		return alignmentExpressionDoesNotWrite(expression.child(node.left)) && alignmentExpressionDoesNotWrite(expression.child(node.right)) &&
			alignmentExpressionDoesNotWrite(expression.child(node.third))
	default:
		return false
	}
}

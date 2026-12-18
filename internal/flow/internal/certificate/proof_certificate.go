package certificate

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	"fmt"
	"slices"
	"strconv"
	"strings"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"

	proofcontracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"

	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
	"github.com/prepaser/eracheck/internal/proofkernel/xmlproof"
)

const proofXMLStatePrefix = "$STATE:XML:"

type proofCertificateNodeKind uint8

const (
	proofCertificateInvalid proofCertificateNodeKind = iota
	proofCertificateInteger
	proofCertificateString
	ProofCertificateFact
	proofCertificateArray
	proofCertificateUnary
	proofCertificateBinary
	proofCertificateConditional
	ProofCertificateCall
	proofCertificateSubstitution
)

type proofCertificateProvenance uint8

const (
	proofProvenanceNone proofCertificateProvenance = iota
	proofProvenanceLiteral
	ProofProvenanceMutableFact
	proofProvenanceImmutableFact
	proofProvenanceSummary
	ProofProvenanceBuiltin
)

type ProofCertificateNode struct {
	Kind       proofCertificateNodeKind   `json:"-"`
	Provenance proofCertificateProvenance `json:"-"`
	Symbol     string                     `json:"-"`
	Value      flowvalue.Value            `json:"-"`
	First      uint32                     `json:"-"`
	Count      uint32                     `json:"-"`
	left       uint32
	right      uint32
	third      uint32
	Present    bool `json:"-"`
	erd        *proofsource.ERDNameCapability
}

type ValueReader interface {
	ValueAt(flowir.ExprRef) flowvalue.Value
}

// certificateDeclarationAuthority supplies immutable source witnesses to a
// certificate. The proof layer only needs these read-only operations; it must
// not retain the runtime proof builder or CFG implementation.
type certificateDeclarationAuthority interface {
	CertificateReader() model.IRReader
	CertificateNamePolicy() pkpolicy.NamePolicy
	CertificateSyntaxPolicy() pkpolicy.SyntaxPolicy
	CertificateArrayDeclaration(owner, name string) (proofsource.ArrayDeclarationWitness, bool)
	CertificateEvaluationContext(owner string) (string, string, bool)
	CertificateSourceFunction(owner string) (pksummary.SummaryFunction, bool)
}

type Certificate struct {
	// Nodes are append-only during capture; the cache never escapes it.
	captureNodes        *[]pkexpr.ExprNode
	Values              ValueReader            `json:"-"`
	Nodes               []ProofCertificateNode `json:"-"`
	Args                []uint32               `json:"-"`
	Root                uint32                 `json:"-"`
	State               flowstate.Reader       `json:"-"`
	aliasFacts          map[string]bool
	arrayReference      bool
	NamePolicy          pkpolicy.NamePolicy   `json:"-"`
	Owner               string                `json:"-"`
	SyntaxPolicy        pkpolicy.SyntaxPolicy `json:"-"`
	fontSize            int
	fontSizeKnown       bool
	Source              string `json:"-"`
	summaryActuals      map[uint32]application.SummaryActualWitness
	SummaryDeclarations SummaryDeclarationSource `json:"-"`
	aggregateSources    map[uint32]string
	Alignment           *pklineage.AlignmentCapability `json:"-"`
	AlignmentCFG        *graph.CFGCertificate          `json:"-"`
	AlignmentDigest     [32]byte                       `json:"-"`
	AlignmentNode       uint32                         `json:"-"`
	AlignmentStatement  uint32                         `json:"-"`
}

type SummaryDeclarationSource struct {
	Authority certificateDeclarationAuthority `json:"-"`
	Owner     string                          `json:"-"`
	Statement model.StatementID               `json:"-"`
}

type exprArrayDeclarationSource struct{ source SummaryDeclarationSource }

func (s exprArrayDeclarationSource) LookupArrayDeclaration(name string) (proofsource.Declaration, bool) {
	witness, ok := s.source.Lookup(name)
	if !ok {
		return proofsource.Declaration{}, false
	}
	return proofsource.Declaration{
		Kind: proofsource.DeclarationArray, File: witness.File, Line: witness.Line,
		EndLine: uint32(witness.Line), Name: witness.Name, Source: witness.Source,
		Digest: witness.Digest, Dimensions: proofsource.DeclarationDimensions(witness),
		StringType: witness.String, CharacterData: witness.CharacterData,
	}, true
}

func (s exprArrayDeclarationSource) LookupArrayDeclarationProof(name string) (pkexpr.ArrayDeclarationProof, bool) {
	if s.source.Authority == nil {
		return pkexpr.ArrayDeclarationProof{}, false
	}
	witness, ok := s.source.Lookup(name)
	if !ok {
		return pkexpr.ArrayDeclarationProof{}, false
	}
	return pkexpr.IssueArrayDeclarationProof(witness, s.source.Authority.CertificateNamePolicy())
}

func (s SummaryDeclarationSource) CertificateSPCharacters() (bool, bool) {
	authority, ok := s.Authority.(interface{ CertificateSPCharacters() (bool, bool) })
	if !ok {
		return false, false
	}
	return authority.CertificateSPCharacters()
}

func (s SummaryDeclarationSource) CertificateSPCharactersContext() (bool, bool, string) {
	authority, ok := s.Authority.(interface{ CertificateSPCharactersContext() (bool, bool, string) })
	if !ok {
		return false, false, ""
	}
	return authority.CertificateSPCharactersContext()
}

func (s SummaryDeclarationSource) LookupEvaluationSource(id uint32) (string, bool) {
	if s.Authority == nil || id == 0 || model.StatementID(id) != s.Statement {
		return "", false
	}
	record, ok := s.Authority.CertificateReader().Statement(s.Statement)
	if !ok {
		return "", false
	}
	return s.Authority.CertificateReader().Text(record.Text), true
}

func (s SummaryDeclarationSource) LookupEvaluationContext(id uint32) (string, string, bool) {
	if s.Authority == nil || id == 0 || model.StatementID(id) != s.Statement {
		return "", "", false
	}
	if authority, ok := s.Authority.(*SourceAuthorities); ok {
		return authority.CertificateStatementEvaluationContext(s.Owner, s.Statement)
	}
	return s.Authority.CertificateEvaluationContext(s.Owner)
}

func (s SummaryDeclarationSource) Lookup(name string) (proofsource.ArrayDeclarationWitness, bool) {
	if s.Authority == nil {
		return proofsource.ArrayDeclarationWitness{}, false
	}
	return s.Authority.CertificateArrayDeclaration(s.Owner, name)
}

func (s SummaryDeclarationSource) LookupArrayDeclaration(name string) (proofsource.ArrayDeclarationWitness, bool) {
	return s.Lookup(name)
}

func CaptureProofCertificate(ref flowir.ExprRef, state flowstate.Reader, declarations SummaryDeclarationSource, owner string, values ValueReader) Certificate {
	certificate := Certificate{Values: values, State: state, NamePolicy: flowstate.ReaderIdentifierPolicy(state), Owner: owner, SummaryDeclarations: declarations, captureNodes: &[]pkexpr.ExprNode{}}
	certificate.fontSize = AbstractFontSize(state)
	certificate.fontSizeKnown = certificate.fontSize >= 8
	if declarations.Authority != nil {
		certificate.SyntaxPolicy = declarations.Authority.CertificateSyntaxPolicy()
	} else if reader, ok := state.(SyntaxPolicyReader); ok {
		certificate.SyntaxPolicy, _ = reader.SyntaxPolicy()
	}
	certificate.Nodes = append(certificate.Nodes, ProofCertificateNode{})
	certificate.Root = certificate.Capture(ref.Arena, ref.ID, state, nil)
	certificate.Values = nil
	certificate.captureNodes = nil
	if len(certificate.summaryActuals) != 0 || len(certificate.aggregateSources) != 0 {
		certificate.Source = flowir.ExpressionSourceID(ref.Arena, ref.ID)
	}
	if len(certificate.summaryActuals) != 0 {
		if evaluation, ok := pkexpr.BindStatementEvaluation(KernelProofCertificate(certificate), uint32(declarations.Statement)); ok {
			for id, witness := range certificate.summaryActuals {
				witness.Evaluation = &evaluation
				certificate.summaryActuals[id] = witness
			}
		}
	}
	return certificate
}

func (c *Certificate) Capture(
	arena *flowir.Arena,
	id model.ExprID,
	state flowstate.Reader,
	substitutions map[string]uint32,
) uint32 {
	if arena == nil || !arena.Contains(id) {
		return 0
	}
	source := arena.NodeAt(id)
	node := ProofCertificateNode{}
	symbol := func() string { return arena.SymbolValue(source.Symbol()) }
	switch source.Kind {
	case model.ExprInteger:
		node.Kind = proofCertificateInteger
		node.Provenance = proofProvenanceLiteral
		node.Value = flowvalue.Constant(source.Integer())
	case model.ExprString:
		node.Kind = proofCertificateString
		node.Provenance = proofProvenanceLiteral
		node.Symbol = symbol()
		node.Value = flowvalue.StringConstant(node.Symbol)
	case model.ExprName:
		rawName := symbol()
		name := flowvalue.StateFactNameWithOwner(c.NamePolicy, rawName, c.Owner)
		sourceName := flowvalue.StateFactName(c.NamePolicy, rawName)
		if name == "" {
			return 0
		}
		witness := substitutions[name]
		if witness == 0 {
			witness = substitutions[name+":0"]
		}
		if witness != 0 {
			node.Kind = proofCertificateSubstitution
			node.Symbol = name
			node.left = witness
			break
		}
		node.Kind = ProofCertificateFact
		node.Symbol = sourceName
		node.Provenance = proofFactProvenance(node.Symbol)
		node.Value, node.Present = c.expressionFact(name, sourceName)
	case model.ExprArray:
		rawName := symbol()
		name := flowvalue.StateFactNameWithOwner(c.NamePolicy, rawName, c.Owner)
		sourceName := flowvalue.StateFactName(c.NamePolicy, rawName)
		if name == "" {
			return 0
		}
		node = c.CaptureArray(arena, source, state, substitutions, sourceName, name)
	case model.ExprUnary:
		node.Kind = proofCertificateUnary
		node.Symbol = symbol()
		node.left = c.Capture(arena, source.Left, state, substitutions)
	case model.ExprBinary:
		node.Kind = proofCertificateBinary
		node.Symbol = symbol()
		node.left = c.Capture(arena, source.Left, state, substitutions)
		node.right = c.Capture(arena, source.Right, state, substitutions)
	case model.ExprConditional:
		node.Kind = proofCertificateConditional
		node.left = c.Capture(arena, source.Left, state, substitutions)
		node.right = c.Capture(arena, source.Right, state, substitutions)
		node.third = c.Capture(arena, source.Third, state, substitutions)
	case model.ExprCall:
		name := flowir.StateName(c.NamePolicy, pkpolicy.NameFunctions, symbol())
		if name == "" {
			return 0
		}
		node = c.CaptureCall(arena, id, source, state, substitutions, name)
	default:
		return 0
	}
	c.Nodes = append(c.Nodes, node)
	index := uint32(len(c.Nodes) - 1)
	if source.Kind == model.ExprCall && AggregateName(symbol()) {
		if c.aggregateSources == nil {
			c.aggregateSources = map[uint32]string{}
		}
		c.aggregateSources[index] = flowir.ExpressionSourceID(arena, id)
	}
	return index
}

func (c *Certificate) CaptureArray(arena *flowir.Arena, source model.ExprNode, state flowstate.Reader, substitutions map[string]uint32, symbol, factSymbol string) ProofCertificateNode {
	node := ProofCertificateNode{Kind: proofCertificateArray, Symbol: symbol, Count: uint32(source.Count)}
	children, fact, factKnown := c.CaptureArrayChildren(arena, source, state, substitutions, factSymbol)
	if factKnown {
		if witness := substitutions[strings.TrimPrefix(fact, "$ARRAY:")]; witness != 0 {
			return ProofCertificateNode{Kind: proofCertificateSubstitution, Symbol: fact, left: witness}
		}
	}
	if factKnown {
		fact = c.CertificateArrayFact(arena, state, source, fact)
	}
	node.First = uint32(len(c.Args))
	c.Args = append(c.Args, children...)
	if factKnown {
		value, present := c.expressionFact(fact, fact)
		node.left = c.AddFact(fact, value)
		c.Nodes[node.left].Present = present
	}
	if _, character := pkexpr.RuntimeCharacterVariableRankWithPolicy(factSymbol, c.NamePolicy); character {
		for _, name := range []string{"TARGET", "ARG"} {
			if value, ok := c.LookupFact(name); ok && value.IsConstant() {
				c.AddFact(name, value)
			}
		}
	}
	return node
}

func (c Certificate) CertificateArrayFact(arena *flowir.Arena, state flowstate.Reader, source model.ExprNode, fact string) string {
	resolved := flowvalue.StateFactNameWithOwner(c.NamePolicy, fact, c.Owner)
	if state == nil || arena == nil {
		return resolved
	}
	raw := strings.TrimPrefix(fact, flowvalue.AbstractArrayPrefix)
	rawBase, _, _ := strings.Cut(raw, ":")
	base := flowvalue.StateFactNameWithOwner(c.NamePolicy, rawBase, c.Owner)
	rank, ok := pkexpr.RuntimeCharacterVariableRankWithPolicy(base, c.NamePolicy)
	if !ok || (int(source.Count) != rank && int(source.Count) != rank+1) {
		return resolved
	}
	prefix := flowvalue.AbstractArrayPrefix + base + ":"
	suffix, valid := strings.CutPrefix(resolved, prefix)
	if !valid {
		return resolved
	}
	if int(source.Count) == rank {
		selector, found := state.LookupFact(flowstate.NewFactKey("TARGET"))
		if !found || !selector.IsConstant() || selector.Min < 0 {
			return resolved
		}
		candidate := prefix + strconv.Itoa(selector.Min) + ":" + suffix
		if _, found := state.LookupFact(flowstate.NewFactKey(candidate)); found {
			return candidate
		}
		return resolved
	}
	selector, tail, valid := strings.Cut(suffix, ":")
	if !valid {
		return resolved
	}
	first := arena.NodeAt(arena.ArgumentAt(int(source.Left)))
	selectorName := "TARGET"
	if first.Kind == model.ExprName {
		selectorName = flowvalue.StateFactNameWithOwner(c.NamePolicy, arena.SymbolValue(first.Symbol()), c.Owner)
	}
	if selectorName != "TARGET" && selectorName != "ARG" {
		return resolved
	}
	target, found := state.LookupFact(flowstate.NewFactKey("TARGET"))
	if !found || !target.IsConstant() || strconv.Itoa(target.Min) != selector {
		return resolved
	}
	if selectorName == "ARG" {
		argument, found := state.LookupFact(flowstate.NewFactKey("ARG"))
		if !found || !argument.IsConstant() || argument.Min != target.Min {
			return resolved
		}
	}
	candidate := prefix + tail
	if _, found := state.LookupFact(flowstate.NewFactKey(candidate)); found {
		return candidate
	}
	return resolved
}

func (c *Certificate) CaptureArrayChildren(arena *flowir.Arena, source model.ExprNode, state flowstate.Reader, substitutions map[string]uint32, symbol string) ([]uint32, string, bool) {
	children := make([]uint32, source.Count)
	fact, factKnown := "$ARRAY:"+symbol, true
	for i := range int(source.Count) {
		children[i] = c.Capture(arena, arena.ArgumentAt(int(source.Left)+i), state, substitutions)
		index, valid := c.replayArraySelector(children[i])
		if !index.IsConstant() || !valid {
			factKnown = false
			continue
		}
		fact += ":" + strconv.Itoa(index.Min)
	}
	return children, fact, factKnown
}

func (c Certificate) replayArraySelector(id uint32) (flowvalue.Value, bool) {
	if id != 0 && int(id) < len(c.Nodes) && c.Nodes[id].Kind == proofCertificateInteger && len(c.summaryActuals) == 0 && len(c.aggregateSources) == 0 && c.Alignment == nil {
		c.Nodes = []ProofCertificateNode{{}, c.Nodes[id]}
		c.captureNodes = nil
		return c.ReplayCaptured(1)
	}
	return c.ReplayCaptured(id)
}

func (c *Certificate) CaptureCall(arena *flowir.Arena, id model.ExprID, source model.ExprNode, state flowstate.Reader, substitutions map[string]uint32, symbol string) ProofCertificateNode {
	node := ProofCertificateNode{Kind: ProofCertificateCall, Symbol: symbol, Provenance: proofCallProvenance(symbol, state), Count: uint32(source.Count)}
	children := make([]uint32, source.Count)
	for i := range int(source.Count) {
		previous := c.arrayReference
		c.arrayReference = i == 0 && AggregateName(symbol)
		children[i] = c.Capture(arena, arena.ArgumentAt(int(source.Left)+i), state, substitutions)
		c.arrayReference = previous
	}
	node.First = uint32(len(c.Args))
	c.Args = append(c.Args, children...)
	c.CaptureCallEvidence(&node, arena, source, state)
	c.CaptureSummaryActualWitness(arena, id, source, symbol)
	return node
}

func (c *Certificate) CaptureSummaryActualWitness(arena *flowir.Arena, id model.ExprID, source model.ExprNode, symbol string) {
	if arena == nil || source.Count == 0 {
		return
	}
	bundle, ok := (KernelProofFacts{State: c.State}).LookupSummary(symbol)
	if !ok || !bundle.HasRefParameters() {
		return
	}
	if c.summaryActuals == nil {
		c.summaryActuals = map[uint32]application.SummaryActualWitness{}
	}
	actuals := make([]application.CallSiteActual, source.Count)
	for index := range int(source.Count) {
		actuals[index] = proofCallActual(arena, arena.ArgumentAt(int(source.Left)+index), c.NamePolicy)
	}
	expression := flowir.ExpressionSourceID(arena, id)
	witness := application.SummaryActualWitness{
		Expression: expression,
		Site: application.CallSiteWitness{
			Source: "CALL " + expression, NamePolicy: c.NamePolicy, SyntaxPolicy: c.SyntaxPolicy, Profile: KernelProofProfile(c.State),
			Command: "CALL", Target: symbol, Actuals: actuals,
		},
	}
	for index, actual := range actuals {
		if names, valid := bundle.RefActualFacts(expression, index); valid {
			for _, symbolic := range names {
				name, resolved := ResolveSummarySourceFact(symbolic, c.State)
				if !resolved {
					continue
				}
				value, exists := c.State.LookupFact(flowstate.NewFactKey(name))
				if !exists || !value.Tracked() {
					continue
				}
				if witness.Facts == nil {
					witness.Facts = map[string]pkexpr.Fact{}
				}
				witness.Facts[name] = pkexpr.Fact{Value: KernelProofValue(value), Auth: ProofFactAuthentication(value)}
				c.AddFact(name, value)
			}
		}
		if bundle.HasBranchReturn() && index == bundle.BranchReturnRefIndex() &&
			(actual.Kind == application.CallSiteActualName || actual.Kind == application.CallSiteActualWholeArray) {
			c.CaptureSelectedBranchFact(arena, source, bundle, index, actual.Name, &witness)
		}
		declaration, ok := c.SummaryDeclarations.Lookup(actual.Name)
		if !ok || (actual.Kind != application.CallSiteActualName && actual.Kind != application.CallSiteActualWholeArray) {
			continue
		}
		if witness.Declarations == nil {
			witness.Declarations = map[int]proofsource.ArrayDeclarationWitness{}
		}
		witness.Declarations[index] = declaration
	}
	c.summaryActuals[uint32(len(c.Nodes))] = witness
}

func proofCallActual(arena *flowir.Arena, id model.ExprID, policies ...pkpolicy.NamePolicy) application.CallSiteActual {
	if arena == nil || !arena.Contains(id) {
		return application.CallSiteActual{Kind: application.CallSiteActualUnknown}
	}
	node := arena.NodeAt(id)
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	name, ok := policy.Normalize(pkpolicy.NameVariables, arena.SymbolValue(node.Symbol()))
	if !ok {
		return application.CallSiteActual{Kind: application.CallSiteActualUnknown}
	}
	switch node.Kind {
	case model.ExprName:
		return application.CallSiteActual{Kind: application.CallSiteActualName, Name: name}
	case model.ExprArray:
		actual := application.CallSiteActual{Kind: application.CallSiteActualElement, Name: name}
		if node.Count == 0 {
			actual.Kind = application.CallSiteActualWholeArray
			return actual
		}
		var suffix strings.Builder
		for index := range int(node.Count) {
			child := arena.NodeAt(arena.ArgumentAt(int(node.Left) + index))
			if child.Kind != model.ExprInteger {
				return actual
			}
			suffix.WriteByte(':')
			suffix.WriteString(strconv.Itoa(child.Integer()))
		}
		actual.Suffix, actual.Exact = suffix.String(), true
		return actual
	default:
		return application.CallSiteActual{Kind: application.CallSiteActualInvalid}
	}
}

func (c *Certificate) CaptureCallEvidence(
	node *ProofCertificateNode,
	arena *flowir.Arena,
	source model.ExprNode,
	state flowstate.Reader,
) {
	args := arena.ArgSpan(source.Left, source.Count)
	if AbstractBuiltinShadowed(state, node.Symbol) {
		c.CaptureSummaryEvidence(node, state, args)
		node.Provenance = proofProvenanceSummary
		return
	}
	if c.CaptureERDEvidence(node, arena, source, state, args) {
		return
	}
	if c.CaptureSummaryEvidence(node, state, args) {
		return
	}
	c.CaptureResourceEvidence(node, state, args)
}

func (c *Certificate) CaptureERDEvidence(node *ProofCertificateNode, arena *flowir.Arena, source model.ExprNode, state flowstate.Reader, args []model.ExprID) bool {
	if node.Symbol != "ERDNAME" && node.Symbol != "GETNUM" && node.Symbol != "GETNUMB" {
		return false
	}
	if source.Kind != model.ExprCall || source.Count < 2 || source.Count > 3 || node.Provenance != ProofProvenanceBuiltin {
		return false
	}
	name := node.Symbol
	variable, optional, valid := erdCertificateCallVariable(arena, args, name)
	if !valid {
		return false
	}
	dimension, explicit, valid := erdCertificateCallDimension(arena, args, optional)
	if !valid {
		return false
	}
	capability, valid := LookupERDAuthority(state, variable, dimension, explicit)
	if !valid {
		return false
	}
	node.erd = &capability
	node.Provenance = ProofProvenanceBuiltin
	return true
}

func erdCertificateCallVariable(arena *flowir.Arena, args []model.ExprID, name string) (string, bool, bool) {
	if arena == nil || len(args) < 2 {
		return "", false, false
	}
	node := arena.NodeAt(args[0])
	if name == "GETNUMB" {
		if node.Kind != model.ExprString {
			return "", false, false
		}
		return arena.SymbolValue(node.Symbol()), false, true
	}
	if node.Kind != model.ExprName {
		return "", false, false
	}
	return flowir.StateName(arena.ArenaPolicy(), pkpolicy.NameVariables, arena.SymbolValue(node.Symbol())), true, true
}

func erdCertificateCallDimension(arena *flowir.Arena, args []model.ExprID, optional bool) (int, bool, bool) {
	if !optional {
		return 1, false, len(args) == 2
	}
	if len(args) == 2 {
		return 1, false, true
	}
	if len(args) != 3 {
		return 0, false, false
	}
	node := arena.NodeAt(args[2])
	if node.Kind != model.ExprInteger || node.Integer() < 1 || node.Integer() > 3 {
		return 0, false, false
	}
	return node.Integer(), true, true
}

func (c *Certificate) CaptureSummaryEvidence(node *ProofCertificateNode, state flowstate.Reader, args []model.ExprID) bool {
	name := node.Symbol
	if fact, ok := c.SymbolQueryFact(name, node); ok {
		node.left = c.AddFact(fact, c.FactValue(fact))
		node.Provenance = proofProvenanceSummary
		return true
	}
	if bundle, ok := (KernelProofFacts{State: state}).LookupSummary(name); ok && bundle.HasBranchReturn() {
		node.Provenance = proofProvenanceSummary
		return true
	}
	if value, ok := state.LookupFact(flowstate.NewFactKey(flowvalue.FunctionFactPrefix + name)); ok {
		node.left = c.AddFact(flowvalue.FunctionFactPrefix+name, value)
		node.Provenance = proofProvenanceSummary
		return true
	}
	if c.CaptureExpressionSummary(node, state, args) {
		return true
	}
	if AbstractBuiltinShadowed(state, name) {
		return false
	}
	if name != "GETDOINGFUNCTION" || len(args) != 0 {
		return false
	}
	value, ok := state.LookupFact(flowstate.NewFactKey("$CONTEXT:FUNCTION"))
	if !ok {
		return false
	}
	node.left = c.AddFact("$CONTEXT:FUNCTION", value)
	node.Provenance = proofProvenanceSummary
	return true
}

func (c *Certificate) CaptureExpressionSummary(node *ProofCertificateNode, state flowstate.Reader, args []model.ExprID) bool {
	summary, ok := state.LookupFact(flowstate.NewFactKey(flowvalue.SummaryFactPrefix + node.Symbol))
	if !ok || summary.Expression.ID == 0 {
		return false
	}
	if _, valid := (KernelProofFacts{State: state}).LookupSummary(node.Symbol); valid {
		node.right = c.AddFact(flowvalue.SummaryFactPrefix+node.Symbol, summary)
		node.Provenance = proofProvenanceSummary
		return true
	}
	params := strings.Split(summary.Dependencies, "\x1f")
	if len(args) > len(params) {
		return false
	}
	substitutions, ok := c.SummarySubstitutions(node, params, state)
	if !ok {
		return false
	}
	node.left = c.Capture(summary.Expression.Arena, summary.Expression.ID, state, substitutions)
	node.right = c.AddFact(flowvalue.SummaryFactPrefix+node.Symbol, summary)
	node.Provenance = proofProvenanceSummary
	return true
}

func (c *Certificate) SummarySubstitutions(node *ProofCertificateNode, params []string, state flowstate.Reader) (map[string]uint32, bool) {
	substitutions := make(map[string]uint32, len(params))
	total, optional, defaults := len(params), []bool(nil), []string(nil)
	if int(node.Count) < len(params) {
		metadata, metadataOK := state.LookupFact(flowstate.NewFactKey(flowvalue.SummaryMetadataPrefix + node.Symbol))
		if !metadataOK || metadata.Kind != flowvalue.StringValue {
			return nil, false
		}
		var decoded bool
		total, optional, defaults, decoded = flowcall.DecodeSummaryCallMetadata(metadata.Text)
		if !decoded {
			return nil, false
		}
	}
	policy := flowstate.ReaderIdentifierPolicy(state)
	for i, param := range params {
		if param == "" {
			continue
		}
		if i >= int(node.Count) {
			if i >= total || !optional[i] || defaults[i] == "" {
				return nil, false
			}
			value, ok := SummaryDefaultValue(defaults[i])
			if !ok {
				return nil, false
			}
			substitutions[flowir.StateName(policy, pkpolicy.NameVariables, param)] = c.AddLiteral(value)
			continue
		}
		child := c.Args[int(node.First)+i]
		value, ok := c.ReplayCaptured(child)
		if !ok || !value.Tracked() {
			return nil, false
		}
		substitutions[flowir.StateName(policy, pkpolicy.NameVariables, param)] = child
	}
	return substitutions, true
}

func (c *Certificate) AddLiteral(value flowvalue.Value) uint32 {
	node := ProofCertificateNode{Kind: proofCertificateInteger, Provenance: proofProvenanceLiteral, Value: value}
	if value.Kind == flowvalue.StringValue {
		node.Kind, node.Symbol = proofCertificateString, value.Text
	}
	c.Nodes = append(c.Nodes, node)
	return uint32(len(c.Nodes) - 1)
}

func (c *Certificate) CaptureResourceEvidence(node *ProofCertificateNode, state flowstate.Reader, args []model.ExprID) {
	name := node.Symbol
	contract, ok := proofcontracts.VerifierContracts[name]
	if !ok || len(args) == 0 || !proofContractNeedsResourceEvidence(contract) && !proofLateResourceEvidence(name) {
		return
	}
	effect := contract.ResourceFamily
	if effect == "none" {
		switch name {
		case "MAP_FROMXML", "MAP_GETKEYS":
			effect = "map"
		case "XML_SET", "XML_SET_BYNAME", "XML_GET", "XML_GET_BYNAME", "XML_REMOVENODE", "XML_REMOVENODE_BYNAME", "XML_REMOVEATTRIBUTE", "XML_REMOVEATTRIBUTE_BYNAME":
			effect = "xml"
		case "GCREATEFROMFILE", "GLOAD", "GSAVE", "GSETCOLOR", "GSETFONT", "CBGSETG", "GFILLRECTANGLE", "GCLEAR":
			effect = "graphics"
		case "XML_ADDNODE", "XML_ADDNODE_BYNAME", "XML_ADDATTRIBUTE", "XML_ADDATTRIBUTE_BYNAME":
			effect = "xml"
		case "SPRITECREATE", "SPRITEANIMECREATE", "SPRITEANIMEADDFRAME":
			effect = "sprite"
		default:
			if !proofContractNeedsResourceEvidence(contract) {
				return
			}
		}
	}
	first := c.CapturedValue(c.Args[int(node.First)])
	if name == "XML_SET" && first.Kind == flowvalue.StringValue && xmlproof.ValidLiteralXMLDocument(first.Text) {
		return
	}
	resource, ok := proofCertificateResourceKey(
		effect, first, KernelProofProfile(state),
	)
	if !ok {
		return
	}
	value, known := state.LookupFact(flowstate.NewFactKey(resource))
	if !known {
		value = flowvalue.Unknown()
	}
	node.left = c.AddFact(resource, value)
	if name != "SPRITECREATE" && name != "SPRITEANIMEADDFRAME" {
		return
	}
	if first.Kind != flowvalue.StringValue {
		return
	}
	if len(args) > 1 {
		graphics := c.CapturedValue(c.Args[int(node.First)+1])
		if graphicsKey, valid := proofCertificateResourceKey("graphics", graphics, KernelProofProfile(state)); valid {
			graphicsValue, known := state.LookupFact(flowstate.NewFactKey(graphicsKey))
			if !known {
				graphicsValue = flowvalue.Unknown()
			}
			c.AddFact(graphicsKey, graphicsValue)
		}
	}
	if name == "SPRITEANIMEADDFRAME" {
		animeKey, valid := pkpolicy.SpriteResourceKey(first.Text, KernelProofProfile(state))
		if !valid {
			return
		}
		animeKey = "$STATE:SPRITEANIME:" + animeKey
		animeValue, known := state.LookupFact(flowstate.NewFactKey(animeKey))
		if !known {
			animeValue = flowvalue.Unknown()
		}
		c.AddFact(animeKey, animeValue)
	}
}

func proofLateResourceEvidence(name string) bool {
	switch name {
	case "MAP_FROMXML", "MAP_GETKEYS", "XML_SET", "XML_SET_BYNAME", "XML_GET", "XML_GET_BYNAME", "XML_REMOVENODE", "XML_REMOVENODE_BYNAME", "XML_REMOVEATTRIBUTE", "XML_REMOVEATTRIBUTE_BYNAME", "XML_ADDNODE", "XML_ADDNODE_BYNAME", "XML_ADDATTRIBUTE", "XML_ADDATTRIBUTE_BYNAME", "DT_CELL_GET", "DT_CELL_GETS", "DT_CELL_ISNULL", "GCREATE", "GFILLRECTANGLE", "GCLEAR",
		"GCREATEFROMFILE", "GLOAD", "GSAVE", "GSETCOLOR", "GSETFONT", "CBGSETG", "SPRITECREATE", "SPRITEANIMECREATE", "SPRITEANIMEADDFRAME":
		return true
	default:
		return false
	}
}

func proofContractNeedsResourceEvidence(contract proofcontracts.Contract) bool {
	return contract.Transfer != "none" ||
		contract.StateResults.Absent.Kind != proofcontracts.StateResultUnknown ||
		contract.StateResults.Present.Kind != proofcontracts.StateResultUnknown
}

func (c Certificate) FactValue(name string) flowvalue.Value {
	value, _ := c.State.LookupFact(flowstate.NewFactKey(name))
	return value
}

func (c Certificate) SymbolQueryFact(name string, node *ProofCertificateNode) (string, bool) {
	switch name {
	case "ISDEFINED", "EXISTMETH", "EXISTVAR", "EXISTFUNCTION":
	default:
		return "", false
	}
	if AbstractBuiltinShadowed(c.State, name) {
		return "", false
	}
	if node.Count < 1 || int(node.First) >= len(c.Args) {
		return "", false
	}
	first, valid := c.ReplayCaptured(c.Args[node.First])
	if !valid || first.Kind != flowvalue.StringValue {
		return "", false
	}
	switch name {
	case "ISDEFINED":
		macro, _ := c.NamePolicy.NormalizeLiteral(pkpolicy.NameVariables, first.Text)
		return "$ISDEFINED:" + macro, macro != "" && node.Count == 1
	case "EXISTMETH":
		return "$EXISTMETH:" + first.Text, node.Count == 1
	case "EXISTVAR":
		return flowvalue.AbstractExistVarPrefix + pkpolicy.OrdinalIgnoreCaseFold(first.Text), node.Count == 1
	case "EXISTFUNCTION":
		if node.Count == 1 {
			return "$EXISTFUNCTION:" + first.Text, true
		}
		if node.Count != 2 || int(node.First)+1 >= len(c.Args) {
			return "", false
		}
		mode, valid := c.ReplayCaptured(c.Args[int(node.First)+1])
		if !valid || !mode.IsConstant() {
			return "", false
		}
		if mode.Min == 0 {
			return "$EXISTFUNCTION:" + first.Text, true
		}
		return "$EXISTFUNCTION_CI:" + pkpolicy.InvariantUpper(first.Text), true
	default:
		return "", false
	}
}

func (c Certificate) CapturedValue(id uint32) flowvalue.Value {
	value, _ := c.ReplayCaptured(id)
	return value
}

func (c Certificate) ReplayCaptured(id uint32) (flowvalue.Value, bool) {
	copy := c
	copy.Root = id
	copy.Source = ""
	return verifyProofCertificate(copy)
}

func (c *Certificate) AddFact(
	name string,
	value flowvalue.Value,
) uint32 {
	c.Nodes = append(c.Nodes, ProofCertificateNode{
		Kind:       ProofCertificateFact,
		Provenance: proofFactProvenance(name),
		Symbol:     name,
		Value:      value,
		Present:    proofFactPresent(c.State, name),
	})
	return uint32(len(c.Nodes) - 1)
}

func (c Certificate) LookupFact(name string) (flowvalue.Value, bool) {
	if c.State == nil {
		return flowvalue.Value{}, false
	}
	return c.State.LookupFact(flowstate.NewFactKey(flowvalue.StateFactNameWithOwner(c.NamePolicy, name, c.Owner)))
}

func (c *Certificate) expressionFact(name, symbol string) (flowvalue.Value, bool) {
	value, found := c.LookupFact(name)
	if found || c.State == nil || c.arrayReference {
		return value, found
	}
	name = flowvalue.StateFactNameWithOwner(c.NamePolicy, name, c.Owner)
	value, found = flowstate.LookupAbstractWriteFact(c.State, name)
	if found {
		if c.aliasFacts == nil {
			c.aliasFacts = make(map[string]bool)
		}
		c.aliasFacts[symbol] = true
	}
	return value, found
}

func BuildProofFactCertificateWithOwner(name string, state flowstate.Reader, owner string) Certificate {
	certificate := Certificate{State: state, NamePolicy: flowstate.ReaderIdentifierPolicy(state), Owner: owner}
	certificate.Nodes = append(certificate.Nodes, ProofCertificateNode{})
	value, _ := certificate.LookupFact(name)
	certificate.Root = certificate.AddFact(name, value)
	return certificate
}

func proofFactProvenance(name string) proofCertificateProvenance {
	if flowvalue.ImmutableAbstractName(name) {
		return proofProvenanceImmutableFact
	}
	return ProofProvenanceMutableFact
}

func proofCallProvenance(
	name string,
	state flowstate.Reader,
) proofCertificateProvenance {
	if _, ok := state.LookupFact(flowstate.NewFactKey(flowvalue.FunctionFactPrefix + name)); ok {
		return proofProvenanceSummary
	}
	if _, ok := state.LookupFact(flowstate.NewFactKey(flowvalue.SummaryFactPrefix + name)); ok {
		return proofProvenanceSummary
	}
	return ProofProvenanceBuiltin
}

func verifyProofCertificate(certificate Certificate) (flowvalue.Value, bool) {
	value, ok := pkexpr.Verify(KernelProofCertificate(certificate))
	return AbstractValueFromKernel(value), ok
}

type KernelProofFacts struct {
	State   flowstate.Reader `json:"-"`
	owner   string
	aliases map[string]bool
}

func (facts KernelProofFacts) Lookup(name string) (pkexpr.Fact, bool) {
	if facts.State == nil {
		return pkexpr.Fact{}, false
	}
	key := flowvalue.StateFactNameWithOwner(flowstate.ReaderIdentifierPolicy(facts.State), name, facts.owner)
	value, ok := facts.State.LookupFact(flowstate.NewFactKey(key))
	if !ok && facts.aliases[name] {
		value, ok = flowstate.LookupAbstractWriteFact(facts.State, key)
	}
	return pkexpr.Fact{
		Value: KernelProofValue(value),
		Auth:  ProofFactAuthentication(value),
	}, ok
}

func ProofFactAuthentication(value flowvalue.Value) string {
	return fmt.Sprintf(
		"%d:%d:%d:%s:%d:%s:%p:%p:%d",
		value.Kind, value.Min, value.Max, value.Text, value.Proof,
		value.Dependencies, value.Expression.Arena, value.Metadata, value.Expression.ID,
	)
}

func kernelProofContracts() map[string]proofcontracts.Contract {
	return proofcontracts.MethodVerifierContracts
}

func KernelProofCertificate(certificate Certificate) pkexpr.ExprCertificate {
	var nodes []pkexpr.ExprNode
	if certificate.captureNodes != nil {
		nodes = *certificate.captureNodes
	} else {
		nodes = make([]pkexpr.ExprNode, 0, len(certificate.Nodes))
	}
	for _, node := range certificate.Nodes[len(nodes):] {
		nodes = append(nodes, kernelProofNode(node))
	}
	if certificate.captureNodes != nil {
		*certificate.captureNodes = nodes
	}
	out := pkexpr.ExprCertificate{
		Nodes: nodes, Args: certificate.Args, Root: certificate.Root, Source: certificate.Source,
		Facts:                KernelProofFacts{State: certificate.State, owner: certificate.Owner, aliases: certificate.aliasFacts},
		Summaries:            application.ProofReader(KernelProofFacts{State: certificate.State, owner: certificate.Owner}),
		EvaluationSources:    certificate.SummaryDeclarations,
		ArrayDeclarations:    exprArrayDeclarationSource{source: certificate.SummaryDeclarations},
		UseVerifierContracts: true,
		FunctionOwner:        certificate.Owner,
		Contracts:            kernelProofContracts(),
		Profile:              KernelProofProfile(certificate.State),
		NamePolicy:           certificate.NamePolicy,
		SyntaxPolicy:         certificate.SyntaxPolicy,
		FontSize:             certificate.fontSize,
		FontSizeKnown:        certificate.fontSizeKnown,
		AlignmentNode:        certificate.AlignmentNode,
	}
	if authority, ok := certificate.SummaryDeclarations.Authority.(interface{ CertificateArrayCatalogDigest() string }); ok {
		out.ArrayCatalogDigest = authority.CertificateArrayCatalogDigest()
	}
	if authority, ok := certificate.SummaryDeclarations.Authority.(interface{ CertificateRandCompatibility() (bool, bool) }); ok {
		out.RandCompatibility, out.RandCompatibilityKnown = authority.CertificateRandCompatibility()
	}
	_ = application.BindApplications(&out, KernelProofFacts{State: certificate.State, owner: certificate.Owner}, certificate.summaryActuals)
	if certificate.Alignment != nil && certificate.AlignmentCFG != nil {
		if proof, ok := pklineage.BindAlignmentCapabilityForCFG(&out, *certificate.Alignment, *certificate.AlignmentCFG, certificate.AlignmentStatement); ok {
			out.Alignment = proof
		}
	}
	if certificate.State != nil {
		if setting, ok := certificate.State.LookupFact(flowstate.NewFactKey(flowvalue.AbstractIgnoreTripleSymbolFact)); ok && setting.IsConstant() {
			if setting.Min == 0 {
				out.TripleSymbolMode = pkpolicy.TripleSymbolExpand
			} else {
				out.TripleSymbolMode = pkpolicy.TripleSymbolLiteral
			}
		}
	}
	bindAggregateProofs(certificate, &out)
	bindDataTableColumnProofs(certificate, &out)
	return out
}

func kernelProofNode(node ProofCertificateNode) pkexpr.ExprNode {
	out := pkexpr.ExprNode{
		Kind: pkexpr.ExprNodeKind(node.Kind), Provenance: pkexpr.Provenance(node.Provenance),
		Symbol: node.Symbol, Value: KernelProofValue(node.Value), Auth: ProofFactAuthentication(node.Value),
		First: node.First, Count: node.Count, Left: node.left, Right: node.right, Third: node.third,
		Present: node.Present, ERDName: node.erd,
	}
	if metadata := node.Value.Metadata; metadata != nil {
		out.ExistVar = metadata.ExistVar
		out.GameBase = metadata.GameBase
	}
	return out
}

func bindDataTableColumnProofs(certificate Certificate, out *pkexpr.ExprCertificate) {
	declarations := certificate.SummaryDeclarations
	if declarations.Authority == nil || declarations.Statement == 0 || certificate.Source == "" ||
		out.Root == 0 || int(out.Root) >= len(out.Nodes) ||
		out.Nodes[out.Root].Kind != pkexpr.ExprCall || out.Nodes[out.Root].Symbol != "DT_COLUMN_ADD" {
		return
	}
	reader := declarations.Authority.CertificateReader()
	if reader == (model.IRReader{}) {
		return
	}
	statementRecord := reader.StatementRef(declarations.Statement)
	if statementRecord == nil {
		return
	}
	statementSource := reader.Text(statementRecord.Text)
	if declarations.Owner == "" {
		return
	}
	function, ok := declarations.Authority.CertificateSourceFunction(declarations.Owner)
	if !ok {
		return
	}
	at, nodeIndex := -1, 0
	for _, line := range function.SourceLines {
		if !line.Active {
			continue
		}
		if line.Ambiguous || nodeIndex >= len(function.CFG.Nodes) {
			return
		}
		if function.CFG.Nodes[nodeIndex].Source == statementSource &&
			line.ID == uint64(declarations.Statement) {
			at = nodeIndex
			break
		}
		nodeIndex++
	}
	if at < 0 {
		return
	}
	certificateCFG := graph.CFGCertificate{
		Nodes: function.CFG.Nodes, FunctionIdentity: function.CFG.FunctionIdentity,
		NamePolicy: certificate.NamePolicy, SyntaxPolicy: certificate.SyntaxPolicy,
		Profile: KernelProofProfile(certificate.State), Authority: function.CFG.Authority,
	}
	pkclaims.BindDataTableColumnPresenceProof(certificateCFG, at, out, out.Root, certificate.Source, uint32(declarations.Statement))
}

func bindAggregateProofs(certificate Certificate, out *pkexpr.ExprCertificate) {
	if len(certificate.aggregateSources) == 0 {
		return
	}
	ids := make([]uint32, 0, len(certificate.aggregateSources))
	for id := range certificate.aggregateSources {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	pending := ids
	for pass := 0; pass < len(ids) && len(pending) != 0; pass++ {
		progress := false
		next := pending[:0]
		for _, id := range pending {
			source := certificate.aggregateSources[id]
			witness, ok := kernelAggregateWitness(certificate, *out, id, source)
			if !ok {
				next = append(next, id)
				continue
			}
			bound := *out
			if bound.Source == "" {
				bound.Source = source
			}
			if !pkclaims.BindArrayAggregate(&bound, witness) {
				next = append(next, id)
				continue
			}
			if out.Source == "" {
				out.Source = bound.Source
			}
			out.AggregateProofs = bound.AggregateProofs
			progress = true
		}
		if !progress {
			return
		}
		pending = next
	}
}

func KernelProofProfile(state flowstate.Reader) pkvalue.EngineProfile {
	if state != nil {
		if value, _ := state.LookupFact(flowstate.NewFactKey(flowvalue.AbstractEmueraEMProfileFact)); value.IsConstant() && value.Min == 1 {
			return pkvalue.EngineEmueraEM
		}
		if value, _ := state.LookupFact(flowstate.NewFactKey(flowvalue.AbstractEmuera1824ProfileFact)); value.IsConstant() && value.Min == 1 {
			return pkvalue.EngineEmuera1824
		}
	}
	return pkvalue.EngineCommon
}

func KernelProofValue(value flowvalue.Value) pkvalue.Value {
	switch value.Kind {
	case flowvalue.IntervalValue:
		return pkvalue.Interval(value.Min, value.Max)
	case flowvalue.StringValue:
		return pkvalue.String(value.Text)
	default:
		return pkvalue.Unknown()
	}
}

func AbstractValueFromKernel(value pkvalue.Value) flowvalue.Value {
	switch value.Kind {
	case pkvalue.IntegerValue:
		return flowvalue.Interval(value.Min, value.Max)
	case pkvalue.StringValue:
		return flowvalue.StringConstant(value.Text)
	default:
		return flowvalue.Unknown()
	}
}

func proofStateResultProfileSupported(profiles proofcontracts.StateResultProfiles, profile pkvalue.EngineProfile) bool {
	switch profile {
	case pkvalue.EngineEmueraEM:
		return profiles.EmueraEM
	case pkvalue.EngineEmuera1824:
		return profiles.Emuera1824
	case pkvalue.EngineCommon:
		return profiles.EmueraEM && profiles.Emuera1824
	default:
		return false
	}
}

func proofResourceStateResultFactKey(certificate Certificate, node ProofCertificateNode, family string) (string, bool) {
	if node.Count == 0 || int(node.First) >= len(certificate.Args) {
		return "", false
	}
	first := certificate.Args[node.First]
	if int(first) >= len(certificate.Nodes) {
		return "", false
	}
	argument := certificate.Nodes[first]
	if argument.Provenance != proofProvenanceLiteral {
		return "", false
	}
	switch family {
	case "map":
		if argument.Kind == proofCertificateString {
			return "$STATE:MAP:" + argument.Symbol, true
		}
	case "xml":
		switch argument.Kind {
		case proofCertificateString:
			return proofXMLStatePrefix + argument.Symbol, true
		case proofCertificateInteger:
			return proofXMLStatePrefix + strconv.Itoa(argument.Value.Min), true
		}
	case "datatable":
		if argument.Kind == proofCertificateString {
			return "$STATE:DT:" + argument.Symbol, true
		}
	case "graphics":
		if argument.Kind == proofCertificateInteger {
			return "$STATE:GRAPHICS:" + strconv.Itoa(argument.Value.Min), true
		}
	case "sprite":
		if argument.Kind == proofCertificateString {
			key, ok := pkpolicy.SpriteResourceKey(argument.Symbol, KernelProofProfile(certificate.State))
			if ok {
				return "$STATE:SPRITE:" + key, true
			}
		}
	}
	return "", false
}

func replayProofStateResult(result proofcontracts.StateResult) (flowvalue.Value, bool) {
	switch result.Kind {
	case proofcontracts.StateResultInteger:
		return flowvalue.Constant(result.Integer), true
	case proofcontracts.StateResultString:
		return flowvalue.StringConstant(result.String), true
	default:
		return flowvalue.Unknown(), false
	}
}

func proofFactPresent(state flowstate.Reader, name string) bool {
	if state == nil {
		return false
	}
	_, ok := state.LookupFact(flowstate.NewFactKey(name))
	return ok
}

func proofCertificateResourceKey(
	effect string,
	value flowvalue.Value,
	profiles ...pkvalue.EngineProfile,
) (string, bool) {
	var id string
	switch effect {
	case "map", "datatable", "sprite":
		if value.Kind != flowvalue.StringValue {
			return "", false
		}
		id = value.Text
		if effect == "sprite" {
			profile := pkvalue.EngineCommon
			if len(profiles) != 0 {
				profile = profiles[0]
			}
			var ok bool
			id, ok = pkpolicy.SpriteResourceKey(id, profile)
			if !ok {
				return "", false
			}
		}
	case "xml":
		if value.Kind == flowvalue.StringValue {
			id = value.Text
		} else if value.IsConstant() {
			id = strconv.Itoa(value.Min)
		} else {
			return "", false
		}
	case "graphics":
		if !value.IsConstant() {
			return "", false
		}
		id = strconv.Itoa(value.Min)
	default:
		return "", false
	}
	prefix := map[string]string{
		"map":       "$STATE:MAP:",
		"xml":       proofXMLStatePrefix,
		"datatable": "$STATE:DT:",
		"graphics":  "$STATE:GRAPHICS:",
		"sprite":    "$STATE:SPRITE:",
	}[effect]
	return prefix + id, prefix != ""
}

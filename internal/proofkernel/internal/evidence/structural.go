package evidence

import (
	"crypto/sha256"
	"encoding/hex"
)

// CFGProofInput is the source-bound portion of a compiled CFG certificate.
// Reachability and node topology are represented by a digest so consumers do
// not need to import the CFG implementation.
type CFGProofInput struct {
	FunctionIdentity   string
	SourceSHA256       string
	PolicyRevision     string
	SyntaxRevision     string
	Profile            uint8
	NodeCount          int
	TopologySHA256     string
	AvailabilitySHA256 string
}

// CFGProof is an opaque proof that a CFG projection was authenticated against
// one source function and runtime policy.
type CFGProof struct {
	functionIdentity   string
	sourceSHA256       string
	policyRevision     string
	syntaxRevision     string
	profile            uint8
	nodeCount          int
	topologySHA256     string
	availabilitySHA256 string
	seal               [sha256.Size]byte
}

func IssueCFGProof(input CFGProofInput) (CFGProof, bool) {
	if input.FunctionIdentity == "" || !validDigest(input.SourceSHA256) || input.PolicyRevision == "" ||
		input.SyntaxRevision == "" || input.NodeCount < 0 || !validDigest(input.TopologySHA256) ||
		input.AvailabilitySHA256 != "" && !validDigest(input.AvailabilitySHA256) {
		return CFGProof{}, false
	}
	proof := CFGProof{
		functionIdentity: input.FunctionIdentity, sourceSHA256: input.SourceSHA256,
		policyRevision: input.PolicyRevision, syntaxRevision: input.SyntaxRevision, profile: input.Profile,
		nodeCount: input.NodeCount, topologySHA256: input.TopologySHA256, availabilitySHA256: input.AvailabilitySHA256,
	}
	proof.seal = cfgProofSeal(proof)
	return proof, true
}

func cfgProofSeal(proof CFGProof) [sha256.Size]byte {
	h := sha256.New()
	writeString(h, proof.functionIdentity)
	writeString(h, proof.sourceSHA256)
	writeString(h, proof.policyRevision)
	writeString(h, proof.syntaxRevision)
	writeUint(h, uint64(proof.profile))
	writeUint(h, uint64(proof.nodeCount))
	writeString(h, proof.topologySHA256)
	writeString(h, proof.availabilitySHA256)
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (proof CFGProof) Valid() bool {
	if proof.functionIdentity == "" || !validDigest(proof.sourceSHA256) || proof.policyRevision == "" ||
		proof.syntaxRevision == "" || proof.nodeCount < 0 || !validDigest(proof.topologySHA256) ||
		proof.availabilitySHA256 != "" && !validDigest(proof.availabilitySHA256) {
		return false
	}
	return proof.seal == cfgProofSeal(proof)
}

func (proof CFGProof) FunctionIdentity() string   { return proof.functionIdentity }
func (proof CFGProof) SourceSHA256() string       { return proof.sourceSHA256 }
func (proof CFGProof) PolicyRevision() string     { return proof.policyRevision }
func (proof CFGProof) SyntaxRevision() string     { return proof.syntaxRevision }
func (proof CFGProof) Profile() uint8             { return proof.profile }
func (proof CFGProof) NodeCount() int             { return proof.nodeCount }
func (proof CFGProof) TopologySHA256() string     { return proof.topologySHA256 }
func (proof CFGProof) AvailabilitySHA256() string { return proof.availabilitySHA256 }

// CFGProofExpectation identifies the CFG context a consumer is about to use.
type CFGProofExpectation struct {
	FunctionIdentity string
	SourceSHA256     string
	PolicyRevision   string
	SyntaxRevision   string
	Profile          uint8
}

func (proof CFGProof) Matches(expectation CFGProofExpectation) bool {
	return proof.Valid() && proof.functionIdentity == expectation.FunctionIdentity &&
		proof.sourceSHA256 == expectation.SourceSHA256 && proof.policyRevision == expectation.PolicyRevision &&
		proof.syntaxRevision == expectation.SyntaxRevision && proof.profile == expectation.Profile
}

// AlignmentProofInput binds an explicit alignment value to a CFG proof and
// one statement. The value is represented by a caller-independent digest.
type AlignmentProofInput struct {
	CFGProof              CFGProof
	Node                  int
	Statement             uint32
	ValueSHA256           string
	SourceSHA256          string
	StatementSourceSHA256 string
	Value                 ValueProjection
}

type AlignmentProof struct {
	cfg                   CFGProof
	node                  int
	statement             uint32
	valueSHA256           string
	sourceSHA256          string
	statementSourceSHA256 string
	value                 ValueProjection
	seal                  [sha256.Size]byte
}

func IssueAlignmentProof(input AlignmentProofInput) (AlignmentProof, bool) {
	if !input.CFGProof.Valid() || input.Node < 0 || input.ValueSHA256 == "" || !validDigest(input.SourceSHA256) ||
		input.SourceSHA256 != input.CFGProof.SourceSHA256() {
		return AlignmentProof{}, false
	}
	proof := AlignmentProof{cfg: input.CFGProof, node: input.Node, statement: input.Statement, valueSHA256: input.ValueSHA256, sourceSHA256: input.SourceSHA256,
		statementSourceSHA256: input.StatementSourceSHA256, value: input.Value}
	proof.seal = alignmentProofSeal(proof)
	return proof, true
}

func alignmentProofSeal(proof AlignmentProof) [sha256.Size]byte {
	h := sha256.New()
	_, _ = h.Write(proof.cfg.seal[:])
	writeUint(h, uint64(proof.node))
	writeUint(h, uint64(proof.statement))
	writeString(h, proof.valueSHA256)
	writeString(h, proof.sourceSHA256)
	writeString(h, proof.statementSourceSHA256)
	writeUint(h, uint64(proof.value.Kind))
	writeUint(h, uint64(int64(proof.value.Min)))
	writeUint(h, uint64(int64(proof.value.Max)))
	writeString(h, proof.value.Text)
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (proof AlignmentProof) Valid() bool {
	return proof.cfg.Valid() && proof.node >= 0 && proof.valueSHA256 != "" && proof.sourceSHA256 == proof.cfg.SourceSHA256() &&
		proof.seal == alignmentProofSeal(proof)
}

func (proof AlignmentProof) CFG() CFGProof                 { return proof.cfg }
func (proof AlignmentProof) Node() int                     { return proof.node }
func (proof AlignmentProof) Statement() uint32             { return proof.statement }
func (proof AlignmentProof) ValueSHA256() string           { return proof.valueSHA256 }
func (proof AlignmentProof) SourceSHA256() string          { return proof.sourceSHA256 }
func (proof AlignmentProof) StatementSourceSHA256() string { return proof.statementSourceSHA256 }
func (proof AlignmentProof) Value() (ValueProjection, bool) {
	return proof.value, proof.Valid() && proof.value.Kind != 0
}

// AggregateProofInput binds a reduction to a source array, range, and set of
// independently certified element facts. Digests keep element implementation
// types out of this package while retaining exact binding.
type AggregateProofInput struct {
	SourceSHA256      string
	PolicyRevision    string
	SyntaxRevision    string
	Profile           uint8
	Array             string
	Kind              uint8
	Axis              uint8
	Start             int
	End               int
	DeclarationSHA256 string
	SelectorsSHA256   string
	ElementsSHA256    string
	ResultSHA256      string
	FactsSHA256       string
	Facts             []FactProjection
	Node              uint32
	CallName          string
	Result            ValueProjection
}

type AggregateProof struct {
	sourceSHA256      string
	policyRevision    string
	syntaxRevision    string
	profile           uint8
	array             string
	kind              uint8
	axis              uint8
	start             int
	end               int
	declarationSHA256 string
	selectorsSHA256   string
	elementsSHA256    string
	resultSHA256      string
	factsSHA256       string
	facts             []FactProjection
	node              uint32
	callName          string
	result            ValueProjection
	seal              [sha256.Size]byte
}

func IssueAggregateProof(input AggregateProofInput) (AggregateProof, bool) {
	if !validDigest(input.SourceSHA256) || input.PolicyRevision == "" || input.SyntaxRevision == "" || input.Array == "" || input.Kind == 0 || input.Axis == 0 ||
		input.Start < 0 || input.End < input.Start || !validDigest(input.DeclarationSHA256) ||
		!validDigest(input.SelectorsSHA256) || !validDigest(input.ElementsSHA256) || !validDigest(input.ResultSHA256) {
		return AggregateProof{}, false
	}
	proof := AggregateProof{
		sourceSHA256: input.SourceSHA256, policyRevision: input.PolicyRevision, syntaxRevision: input.SyntaxRevision, profile: input.Profile,
		array: input.Array, kind: input.Kind, axis: input.Axis,
		start: input.Start, end: input.End, declarationSHA256: input.DeclarationSHA256,
		selectorsSHA256: input.SelectorsSHA256, elementsSHA256: input.ElementsSHA256, resultSHA256: input.ResultSHA256,
		node: input.Node, callName: input.CallName, result: input.Result,
	}
	if input.FactsSHA256 != "" && !validDigest(input.FactsSHA256) {
		return AggregateProof{}, false
	}
	if input.FactsSHA256 != "" && input.FactsSHA256 != factProjectionsDigest(input.Facts) {
		return AggregateProof{}, false
	}
	proof.factsSHA256 = input.FactsSHA256
	proof.facts = cloneFactProjections(input.Facts)
	if proof.factsSHA256 == "" && len(proof.facts) != 0 {
		proof.factsSHA256 = factProjectionsDigest(proof.facts)
	}
	proof.seal = aggregateProofSeal(proof)
	return proof, true
}

func aggregateProofSeal(proof AggregateProof) [sha256.Size]byte {
	h := sha256.New()
	writeString(h, proof.sourceSHA256)
	writeString(h, proof.policyRevision)
	writeString(h, proof.syntaxRevision)
	writeUint(h, uint64(proof.profile))
	writeString(h, proof.array)
	writeUint(h, uint64(proof.kind))
	writeUint(h, uint64(proof.axis))
	writeUint(h, uint64(proof.start))
	writeUint(h, uint64(proof.end))
	writeString(h, proof.declarationSHA256)
	writeString(h, proof.selectorsSHA256)
	writeString(h, proof.elementsSHA256)
	writeString(h, proof.resultSHA256)
	writeString(h, proof.factsSHA256)
	for _, fact := range proof.facts {
		writeString(h, fact.Name)
		writeString(h, fact.Auth)
		writeUint(h, uint64(fact.Value.Kind))
		writeUint(h, uint64(int64(fact.Value.Min)))
		writeUint(h, uint64(int64(fact.Value.Max)))
		writeString(h, fact.Value.Text)
		writeUint(h, boolUint(fact.Present))
	}
	writeUint(h, uint64(proof.node))
	writeString(h, proof.callName)
	writeUint(h, uint64(proof.result.Kind))
	writeUint(h, uint64(int64(proof.result.Min)))
	writeUint(h, uint64(int64(proof.result.Max)))
	writeString(h, proof.result.Text)
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (proof AggregateProof) Valid() bool {
	return validDigest(proof.sourceSHA256) && proof.policyRevision != "" && proof.syntaxRevision != "" && proof.array != "" && proof.kind != 0 && proof.axis != 0 && proof.start >= 0 && proof.end >= proof.start &&
		validDigest(proof.declarationSHA256) && validDigest(proof.selectorsSHA256) && validDigest(proof.elementsSHA256) && validDigest(proof.resultSHA256) &&
		(proof.factsSHA256 == "" || validDigest(proof.factsSHA256)) &&
		proof.seal == aggregateProofSeal(proof)
}

func (proof AggregateProof) SourceSHA256() string      { return proof.sourceSHA256 }
func (proof AggregateProof) PolicyRevision() string    { return proof.policyRevision }
func (proof AggregateProof) SyntaxRevision() string    { return proof.syntaxRevision }
func (proof AggregateProof) Profile() uint8            { return proof.profile }
func (proof AggregateProof) Array() string             { return proof.array }
func (proof AggregateProof) Kind() uint8               { return proof.kind }
func (proof AggregateProof) Axis() uint8               { return proof.axis }
func (proof AggregateProof) Start() int                { return proof.start }
func (proof AggregateProof) End() int                  { return proof.end }
func (proof AggregateProof) DeclarationSHA256() string { return proof.declarationSHA256 }
func (proof AggregateProof) SelectorsSHA256() string   { return proof.selectorsSHA256 }
func (proof AggregateProof) ElementsSHA256() string    { return proof.elementsSHA256 }
func (proof AggregateProof) ResultSHA256() string      { return proof.resultSHA256 }
func (proof AggregateProof) Node() uint32              { return proof.node }
func (proof AggregateProof) CallName() string          { return proof.callName }
func (proof AggregateProof) Result() (ValueProjection, bool) {
	return proof.result, proof.Valid() && proof.result.Kind != 0
}

type FactProjection struct {
	Name    string
	Auth    string
	Value   ValueProjection
	Present bool
}

func cloneFactProjections(facts []FactProjection) []FactProjection {
	return append([]FactProjection(nil), facts...)
}

func factProjectionsDigest(facts []FactProjection) string {
	h := sha256.New()
	for _, fact := range facts {
		writeString(h, fact.Name)
		writeString(h, fact.Auth)
		writeUint(h, uint64(fact.Value.Kind))
		writeUint(h, uint64(int64(fact.Value.Min)))
		writeUint(h, uint64(int64(fact.Value.Max)))
		writeString(h, fact.Value.Text)
		writeUint(h, boolUint(fact.Present))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func FactProjectionsDigest(facts []FactProjection) string { return factProjectionsDigest(facts) }

func (proof AggregateProof) FactsSHA256() string { return proof.factsSHA256 }
func (proof AggregateProof) Facts() []FactProjection {
	return cloneFactProjections(proof.facts)
}
func (proof AggregateProof) MatchesFacts(facts []FactProjection) bool {
	return proof.Valid() && proof.factsSHA256 != "" && proof.factsSHA256 == factProjectionsDigest(facts) && equalFactProjections(proof.facts, facts)
}

func equalFactProjections(left, right []FactProjection) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

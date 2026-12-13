// Package evidence contains source-bound proof tokens shared by proofkernel
// layers. It deliberately has no dependency on the proofkernel package.
package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"sort"
)

// SummaryDependency identifies one authenticated summary dependency. The
// closure is part of the proof so a caller cannot replace a transitive callee
// while retaining the same direct dependency name.
type SummaryDependency struct {
	Name           string
	Identity       string
	SourceSHA256   string
	PolicyRevision string
	ProofSeal      string
}

// SummaryBatchDependency is the authenticated project-level dependency
// closure used by CFG consumers when resolving a summary target.
type SummaryBatchDependency struct {
	Name             string
	Identity         string
	DefinitionSHA256 string
	Debug            bool
	Calls            []string
}

type summaryBatchData struct {
	dependencies []SummaryBatchDependency
	names        map[string]bool
	fingerprint  string
	seal         [sha256.Size]byte
}

// SummaryBatchProjection is an immutable, sealed dependency closure shared by call proofs.
type SummaryBatchProjection struct {
	data *summaryBatchData
}

func (projection SummaryBatchProjection) Valid() bool { return projection.data != nil }

func IssueSummaryBatchProjection(values []SummaryBatchDependency, fingerprint string) (SummaryBatchProjection, bool) {
	if len(values) == 0 || !validDigest(fingerprint) {
		return SummaryBatchProjection{}, false
	}
	dependencies := cloneBatchDependencies(values)
	sort.Slice(dependencies, func(i, j int) bool { return dependencies[i].Name < dependencies[j].Name })
	names := make(map[string]bool, len(dependencies))
	for index := range dependencies {
		dependency := &dependencies[index]
		if dependency.Name == "" || names[dependency.Name] || !validDigest(dependency.DefinitionSHA256) {
			return SummaryBatchProjection{}, false
		}
		names[dependency.Name] = true
		sort.Strings(dependency.Calls)
		for i, call := range dependency.Calls {
			if call == "" || i > 0 && dependency.Calls[i-1] == call {
				return SummaryBatchProjection{}, false
			}
		}
	}
	h := sha256.New()
	writeString(h, fingerprint)
	writeUint(h, uint64(len(dependencies)))
	for _, dependency := range dependencies {
		writeString(h, dependency.Name)
		writeString(h, dependency.Identity)
		writeString(h, dependency.DefinitionSHA256)
		writeUint(h, boolValue(dependency.Debug))
		writeUint(h, uint64(len(dependency.Calls)))
		for _, call := range dependency.Calls {
			writeString(h, call)
		}
	}
	data := &summaryBatchData{dependencies: dependencies, names: names, fingerprint: fingerprint}
	copy(data.seal[:], h.Sum(nil))
	return SummaryBatchProjection{data: data}, true
}

// SummaryParameter is the source-bound signature projection used by callers
// that need to bind actual arguments without importing summary state.
type SummaryParameter struct {
	Name       string
	Target     string
	Kind       uint8
	Ref        bool
	Optional   bool
	Default    string
	Dimensions []int
}

// ValueProjection is the package-neutral representation of an authenticated
// summary value. Consumers convert it into their local value type.
type ValueProjection struct {
	Kind uint8
	Min  int
	Max  int
	Text string
}

type SummaryMutationProjection struct {
	Kind      uint8
	Name      string
	Parameter int
	Suffix    string
}

type BranchExpressionProjection struct {
	Kind      uint8
	Symbol    string
	Value     int
	Left      *BranchExpressionProjection
	Right     *BranchExpressionProjection
	Third     *BranchExpressionProjection
	Arguments []*BranchExpressionProjection
}

type BranchReturnNodeProjection struct {
	Condition *BranchExpressionProjection
	Value     *BranchExpressionProjection
	WhenTrue  *BranchReturnNodeProjection
	WhenFalse *BranchReturnNodeProjection
}

type BranchReturnProjection struct {
	Name string
	Root *BranchReturnNodeProjection
}

type SummaryStateProjection struct {
	Effects                   uint64
	Unknown                   uint64
	Writes                    uint8
	MayReturn                 bool
	ReturnKnown               bool
	ReturnValue               ValueProjection
	Pure                      bool
	NormalCompletion          bool
	ReadGlobal                bool
	ReadGlobalElement         bool
	LiteralZeroReturn         bool
	DirectRefReturn           bool
	GlobalDependencies        []string
	GlobalElementDependencies []string
	Mutations                 []SummaryMutationProjection
	ReadOnlyRef               []bool
}

// ReturnExpressionProgram is the immutable source-bound return program
// projection. The expression verifier can consume its source without
// importing summary's arena or evaluator.
type ReturnExpressionProgram struct {
	source string
	digest [sha256.Size]byte
}

func issueReturnExpressionProgram(source string) ReturnExpressionProgram {
	return ReturnExpressionProgram{source: source, digest: sha256.Sum256([]byte(source))}
}

func (program ReturnExpressionProgram) Valid() bool {
	return program.digest == sha256.Sum256([]byte(program.source))
}

func (program ReturnExpressionProgram) Source() string { return program.source }
func (program ReturnExpressionProgram) Digest() string {
	return hex.EncodeToString(program.digest[:])
}

// SummaryCallProofInput is the issuer-side projection of a verified summary.
// It contains only stable source and proof data; there is no Verified flag for
// callers to assert.
type SummaryCallProofInput struct {
	Name                    string
	PolicyRevision          string
	SyntaxRevision          string
	Profile                 uint8
	Debug                   bool
	Identity                string
	SourceSHA256            string
	DefinitionSHA256        string
	ContextRevision         string
	CFGIdentity             string
	ContextSHA256           string
	Fields                  uint16
	Expression              string
	ReturnExpressionProgram []byte
	Parameters              []SummaryParameter
	Dependencies            []SummaryDependency
	Batch                   SummaryBatchProjection
	BatchRoot               string
	StateSeal               string
	BranchFingerprint       string
	CompletionSeal          string
	NormalCompletion        bool
	PostFingerprint         string
	State                   SummaryStateProjection
	Branch                  BranchReturnProjection
}

// SummaryCallProof is an opaque source-bound proof projection. Its fields are
// private by design: callers can inspect a projection through accessors but
// cannot manufacture a valid proof by setting exported metadata.
type SummaryCallProof struct {
	name                    string
	policyRevision          string
	syntaxRevision          string
	profile                 uint8
	debug                   bool
	identity                string
	sourceSHA256            string
	definitionSHA256        string
	contextRevision         string
	cfgIdentity             string
	contextSHA256           string
	fields                  uint16
	expression              string
	returnExpressionProgram []byte
	returnProgram           ReturnExpressionProgram
	parameters              []SummaryParameter
	dependencies            []SummaryDependency
	batch                   SummaryBatchProjection
	batchRoot               string
	stateSeal               string
	branchFingerprint       string
	completionSeal          string
	normalCompletion        bool
	postFingerprint         string
	state                   SummaryStateProjection
	branch                  BranchReturnProjection
	seal                    [sha256.Size]byte
}

// IssueSummaryCallProof creates a token only from a complete source-bound
// projection. Empty identity, malformed digests, duplicate dependencies, and
// dependency cycles represented by duplicate names are rejected here.
func IssueSummaryCallProof(input SummaryCallProofInput) (SummaryCallProof, bool) {
	if !validSummaryCallProofInput(input) {
		return SummaryCallProof{}, false
	}
	dependencies := cloneDependencies(input.Dependencies)
	sort.Slice(dependencies, func(i, j int) bool { return dependencies[i].Name < dependencies[j].Name })
	proof := SummaryCallProof{
		name: input.Name, policyRevision: input.PolicyRevision, syntaxRevision: input.SyntaxRevision,
		profile: input.Profile, debug: input.Debug, identity: input.Identity,
		sourceSHA256: input.SourceSHA256, definitionSHA256: input.DefinitionSHA256,
		contextRevision: input.ContextRevision, cfgIdentity: input.CFGIdentity,
		contextSHA256: input.ContextSHA256, fields: input.Fields,
		expression: input.Expression, returnExpressionProgram: append([]byte(nil), input.ReturnExpressionProgram...),
		returnProgram: issueReturnExpressionProgram(input.Expression),
		parameters:    cloneParameters(input.Parameters), dependencies: dependencies,
		batch: input.Batch, batchRoot: input.BatchRoot,
		stateSeal: input.StateSeal, branchFingerprint: input.BranchFingerprint,
		completionSeal: input.CompletionSeal, normalCompletion: input.NormalCompletion, postFingerprint: input.PostFingerprint,
		state: cloneSummaryState(input.State), branch: cloneBranchReturn(input.Branch),
	}
	proof.seal = summaryCallProofSeal(proof)
	return proof, true
}

func validSummaryCallProofInput(input SummaryCallProofInput) bool {
	if input.Name == "" || input.PolicyRevision == "" || input.SyntaxRevision == "" || input.Identity == "" ||
		input.ContextRevision == "" || !validDigest(input.SourceSHA256) || !validDigest(input.DefinitionSHA256) ||
		!validDigest(input.ContextSHA256) || input.StateSeal == "" {
		return false
	}
	if input.CompletionSeal != "" && !validDigest(input.CompletionSeal) ||
		input.PostFingerprint != "" && !validDigest(input.PostFingerprint) {
		return false
	}
	seen := make(map[string]bool, len(input.Dependencies))
	for _, dependency := range input.Dependencies {
		if dependency.Name == "" || seen[dependency.Name] || dependency.Identity == "" ||
			!validDigest(dependency.SourceSHA256) || dependency.PolicyRevision == "" || !validDigest(dependency.ProofSeal) {
			return false
		}
		seen[dependency.Name] = true
	}
	if input.Batch.data == nil && input.BatchRoot != "" || input.Batch.data != nil && (input.BatchRoot == "" || !input.Batch.data.names[input.BatchRoot]) {
		return false
	}
	if input.Branch.Root != nil {
		if input.Branch.Name == "" || !validBranchReturnNode(input.Branch.Root, 0) {
			return false
		}
	}
	seenParameters := make(map[string]bool, len(input.Parameters))
	for _, parameter := range input.Parameters {
		if parameter.Name == "" || parameter.Target == "" || seenParameters[parameter.Target] {
			return false
		}
		seenParameters[parameter.Target] = true
		for _, dimension := range parameter.Dimensions {
			if dimension < 0 {
				return false
			}
		}
	}
	return true
}

func validBranchReturnNode(node *BranchReturnNodeProjection, depth int) bool {
	if node == nil || depth >= 128 {
		return true
	}
	if node.Condition == nil && node.Value == nil || node.Condition != nil && node.Value != nil {
		return false
	}
	if node.Condition != nil && (node.WhenTrue == nil || node.WhenFalse == nil) {
		return false
	}
	if node.Value != nil && (node.WhenTrue != nil || node.WhenFalse != nil) {
		return false
	}
	return validBranchExpression(node.Condition, depth+1) && validBranchExpression(node.Value, depth+1) &&
		validBranchReturnNode(node.WhenTrue, depth+1) && validBranchReturnNode(node.WhenFalse, depth+1)
}

func validBranchExpression(expression *BranchExpressionProjection, depth int) bool {
	if expression == nil {
		return true
	}
	if depth >= 128 || expression.Kind == 0 || len(expression.Arguments) > 65535 {
		return false
	}
	if expression.Kind == 1 && expression.Symbol != "" || expression.Kind == 2 && expression.Symbol == "" {
		return false
	}
	if !validBranchExpression(expression.Left, depth+1) || !validBranchExpression(expression.Right, depth+1) || !validBranchExpression(expression.Third, depth+1) {
		return false
	}
	for _, argument := range expression.Arguments {
		if !validBranchExpression(argument, depth+1) {
			return false
		}
	}
	return true
}

func validDigest(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func cloneDependencies(values []SummaryDependency) []SummaryDependency {
	if len(values) == 0 {
		return nil
	}
	return append([]SummaryDependency(nil), values...)
}

func cloneParameters(values []SummaryParameter) []SummaryParameter {
	if len(values) == 0 {
		return nil
	}
	result := make([]SummaryParameter, len(values))
	for index, parameter := range values {
		result[index] = parameter
		result[index].Dimensions = append([]int(nil), parameter.Dimensions...)
	}
	return result
}

func cloneSummaryState(state SummaryStateProjection) SummaryStateProjection {
	state.ReadOnlyRef = append([]bool(nil), state.ReadOnlyRef...)
	state.GlobalDependencies = append([]string(nil), state.GlobalDependencies...)
	state.GlobalElementDependencies = append([]string(nil), state.GlobalElementDependencies...)
	state.Mutations = append([]SummaryMutationProjection(nil), state.Mutations...)
	return state
}

func cloneBranchReturn(branch BranchReturnProjection) BranchReturnProjection {
	branch.Root = cloneBranchReturnNode(branch.Root)
	return branch
}

func cloneBranchReturnNode(node *BranchReturnNodeProjection) *BranchReturnNodeProjection {
	if node == nil {
		return nil
	}
	return &BranchReturnNodeProjection{
		Condition: cloneBranchExpression(node.Condition),
		Value:     cloneBranchExpression(node.Value),
		WhenTrue:  cloneBranchReturnNode(node.WhenTrue),
		WhenFalse: cloneBranchReturnNode(node.WhenFalse),
	}
}

func cloneBranchExpression(expression *BranchExpressionProjection) *BranchExpressionProjection {
	if expression == nil {
		return nil
	}
	result := &BranchExpressionProjection{
		Kind: expression.Kind, Symbol: expression.Symbol, Value: expression.Value,
		Left: cloneBranchExpression(expression.Left), Right: cloneBranchExpression(expression.Right), Third: cloneBranchExpression(expression.Third),
	}
	for _, argument := range expression.Arguments {
		result.Arguments = append(result.Arguments, cloneBranchExpression(argument))
	}
	return result
}

func cloneBatchDependencies(values []SummaryBatchDependency) []SummaryBatchDependency {
	if len(values) == 0 {
		return nil
	}
	result := make([]SummaryBatchDependency, len(values))
	for index, dependency := range values {
		result[index] = dependency
		result[index].Calls = append([]string(nil), dependency.Calls...)
	}
	return result
}

func summaryCallProofSeal(proof SummaryCallProof) [sha256.Size]byte {
	h := sha256.New()
	writeString(h, proof.name)
	writeString(h, proof.policyRevision)
	writeString(h, proof.syntaxRevision)
	writeUint(h, uint64(proof.profile))
	writeUint(h, boolValue(proof.debug))
	writeString(h, proof.identity)
	writeString(h, proof.sourceSHA256)
	writeString(h, proof.definitionSHA256)
	writeString(h, proof.contextRevision)
	writeString(h, proof.cfgIdentity)
	writeString(h, proof.contextSHA256)
	writeUint(h, uint64(proof.fields))
	writeString(h, proof.expression)
	writeString(h, proof.returnProgram.Source())
	_, _ = h.Write(proof.returnProgram.digest[:])
	writeBytes(h, proof.returnExpressionProgram)
	writeUint(h, uint64(len(proof.parameters)))
	for _, parameter := range proof.parameters {
		writeString(h, parameter.Name)
		writeString(h, parameter.Target)
		writeUint(h, uint64(parameter.Kind))
		writeUint(h, boolValue(parameter.Ref))
		writeUint(h, boolValue(parameter.Optional))
		writeString(h, parameter.Default)
		writeUint(h, uint64(len(parameter.Dimensions)))
		for _, dimension := range parameter.Dimensions {
			writeUint(h, uint64(dimension))
		}
	}
	writeUint(h, uint64(len(proof.dependencies)))
	for _, dependency := range proof.dependencies {
		writeString(h, dependency.Name)
		writeString(h, dependency.Identity)
		writeString(h, dependency.SourceSHA256)
		writeString(h, dependency.PolicyRevision)
		writeString(h, dependency.ProofSeal)
	}
	if proof.batch.data == nil {
		writeUint(h, 0)
	} else {
		writeUint(h, 1)
		_, _ = h.Write(proof.batch.data.seal[:])
	}
	writeString(h, proof.batchRoot)
	writeString(h, proof.stateSeal)
	writeString(h, proof.branchFingerprint)
	writeString(h, proof.completionSeal)
	writeUint(h, boolValue(proof.normalCompletion))
	writeString(h, proof.postFingerprint)
	writeUint(h, proof.state.Effects)
	writeUint(h, proof.state.Unknown)
	writeUint(h, uint64(proof.state.Writes))
	writeUint(h, boolValue(proof.state.MayReturn))
	writeUint(h, boolValue(proof.state.ReturnKnown))
	writeUint(h, uint64(proof.state.ReturnValue.Kind))
	writeUint(h, uint64(int64(proof.state.ReturnValue.Min)))
	writeUint(h, uint64(int64(proof.state.ReturnValue.Max)))
	writeString(h, proof.state.ReturnValue.Text)
	writeUint(h, boolValue(proof.state.Pure))
	writeUint(h, boolValue(proof.state.NormalCompletion))
	writeUint(h, boolValue(proof.state.ReadGlobal))
	writeUint(h, boolValue(proof.state.ReadGlobalElement))
	writeUint(h, boolValue(proof.state.LiteralZeroReturn))
	writeUint(h, boolValue(proof.state.DirectRefReturn))
	writeUint(h, uint64(len(proof.state.GlobalDependencies)))
	for _, dependency := range proof.state.GlobalDependencies {
		writeString(h, dependency)
	}
	writeUint(h, uint64(len(proof.state.GlobalElementDependencies)))
	for _, dependency := range proof.state.GlobalElementDependencies {
		writeString(h, dependency)
	}
	writeUint(h, uint64(len(proof.state.Mutations)))
	for _, mutation := range proof.state.Mutations {
		writeUint(h, uint64(mutation.Kind))
		writeString(h, mutation.Name)
		writeUint(h, uint64(int64(mutation.Parameter)))
		writeString(h, mutation.Suffix)
	}
	writeUint(h, uint64(len(proof.state.ReadOnlyRef)))
	for _, readOnly := range proof.state.ReadOnlyRef {
		writeUint(h, boolValue(readOnly))
	}
	writeBranchReturn(h, proof.branch)
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func writeString(h interface{ Write([]byte) (int, error) }, value string) {
	_, _ = h.Write([]byte{byte(len(value) >> 24), byte(len(value) >> 16), byte(len(value) >> 8), byte(len(value))})
	_, _ = h.Write([]byte(value))
}

func writeUint(h interface{ Write([]byte) (int, error) }, value uint64) {
	_, _ = h.Write([]byte{byte(value >> 56), byte(value >> 48), byte(value >> 40), byte(value >> 32), byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)})
}

func writeBytes(h interface{ Write([]byte) (int, error) }, value []byte) {
	writeUint(h, uint64(len(value)))
	_, _ = h.Write(value)
}

func writeBranchReturn(h interface{ Write([]byte) (int, error) }, branch BranchReturnProjection) {
	writeString(h, branch.Name)
	var walk func(*BranchReturnNodeProjection)
	walk = func(node *BranchReturnNodeProjection) {
		if node == nil {
			writeUint(h, 0)
			return
		}
		writeUint(h, 1)
		writeBranchExpression(h, node.Condition)
		writeBranchExpression(h, node.Value)
		walk(node.WhenTrue)
		walk(node.WhenFalse)
	}
	walk(branch.Root)
}

func writeBranchExpression(h interface{ Write([]byte) (int, error) }, expression *BranchExpressionProjection) {
	if expression == nil {
		writeUint(h, 0)
		return
	}
	writeUint(h, 1)
	writeUint(h, uint64(expression.Kind))
	writeString(h, expression.Symbol)
	writeUint(h, uint64(int64(expression.Value)))
	writeBranchExpression(h, expression.Left)
	writeBranchExpression(h, expression.Right)
	writeBranchExpression(h, expression.Third)
	writeUint(h, uint64(len(expression.Arguments)))
	for _, argument := range expression.Arguments {
		writeBranchExpression(h, argument)
	}
}

func boolValue(value bool) uint64 {
	if value {
		return 1
	}
	return 0
}

// Valid authenticates the complete proof, including the immutable dependency
// closure. It is safe to call on a zero value.
func (proof SummaryCallProof) Valid() bool {
	if !validSummaryCallProofInput(proof.input()) {
		return false
	}
	return proof.returnProgram.Valid() && proof.returnProgram.Source() == proof.expression && proof.seal == summaryCallProofSeal(proof)
}

// Present reports whether an issuer supplied a proof projection. A missing
// projection is distinct from a malformed one so compatibility adapters can
// retain their established eligibility rules while new consumers fail closed.
func (proof SummaryCallProof) Present() bool {
	return proof.name != "" || proof.seal != [sha256.Size]byte{}
}

func (proof SummaryCallProof) input() SummaryCallProofInput {
	return SummaryCallProofInput{
		Name: proof.name, PolicyRevision: proof.policyRevision, SyntaxRevision: proof.syntaxRevision,
		Profile: proof.profile, Debug: proof.debug, Identity: proof.identity,
		SourceSHA256: proof.sourceSHA256, DefinitionSHA256: proof.definitionSHA256,
		ContextRevision: proof.contextRevision, CFGIdentity: proof.cfgIdentity,
		ContextSHA256: proof.contextSHA256, Fields: proof.fields, Expression: proof.expression,
		ReturnExpressionProgram: proof.returnExpressionProgram, Parameters: proof.parameters,
		Dependencies: proof.dependencies, Batch: proof.batch, BatchRoot: proof.batchRoot,
		StateSeal: proof.stateSeal, BranchFingerprint: proof.branchFingerprint,
		CompletionSeal: proof.completionSeal, NormalCompletion: proof.normalCompletion, PostFingerprint: proof.postFingerprint,
		State: proof.state, Branch: proof.branch,
	}
}

// SummaryCallProofExpectation identifies the complete source and runtime
// identity a consumer is about to use.
type SummaryCallProofExpectation struct {
	Name            string
	PolicyRevision  string
	SyntaxRevision  string
	Profile         uint8
	Debug           bool
	Identity        string
	SourceSHA256    string
	ContextRevision string
	CFGIdentity     string
	ContextSHA256   string
}

func (proof SummaryCallProof) Matches(expectation SummaryCallProofExpectation) bool {
	return proof.Valid() && expectation.Name != "" && proof.name == expectation.Name &&
		proof.policyRevision == expectation.PolicyRevision && proof.syntaxRevision == expectation.SyntaxRevision &&
		proof.profile == expectation.Profile && proof.debug == expectation.Debug && proof.identity == expectation.Identity &&
		proof.sourceSHA256 == expectation.SourceSHA256 && proof.contextRevision == expectation.ContextRevision &&
		proof.contextSHA256 == expectation.ContextSHA256 &&
		(expectation.CFGIdentity == "" || proof.cfgIdentity == expectation.CFGIdentity)
}

func (proof SummaryCallProof) Name() string             { return proof.name }
func (proof SummaryCallProof) PolicyRevision() string   { return proof.policyRevision }
func (proof SummaryCallProof) SyntaxRevision() string   { return proof.syntaxRevision }
func (proof SummaryCallProof) Profile() uint8           { return proof.profile }
func (proof SummaryCallProof) Debug() bool              { return proof.debug }
func (proof SummaryCallProof) Identity() string         { return proof.identity }
func (proof SummaryCallProof) SourceSHA256() string     { return proof.sourceSHA256 }
func (proof SummaryCallProof) DefinitionSHA256() string { return proof.definitionSHA256 }
func (proof SummaryCallProof) ContextRevision() string  { return proof.contextRevision }
func (proof SummaryCallProof) CFGIdentity() string      { return proof.cfgIdentity }
func (proof SummaryCallProof) ContextSHA256() string    { return proof.contextSHA256 }
func (proof SummaryCallProof) Fields() uint16           { return proof.fields }
func (proof SummaryCallProof) Expression() string       { return proof.expression }
func (proof SummaryCallProof) NormalCompletion() bool {
	return proof.normalCompletion && proof.state.NormalCompletion
}
func (proof SummaryCallProof) State() SummaryStateProjection { return cloneSummaryState(proof.state) }

func (proof SummaryCallProof) Branch() BranchReturnProjection { return cloneBranchReturn(proof.branch) }

// ReturnProgram returns the typed source-bound program projection.
func (proof SummaryCallProof) ReturnProgram() ReturnExpressionProgram { return proof.returnProgram }

// ReturnExpressionProgram returns a copy of the source-bound expression
// program projection.
func (proof SummaryCallProof) ReturnExpressionProgram() []byte {
	return append([]byte(nil), proof.returnExpressionProgram...)
}
func (proof SummaryCallProof) Parameters() []SummaryParameter {
	return cloneParameters(proof.parameters)
}

// MatchesSignature binds both the parameter projection and the return
// expression program before a consumer evaluates a call.
func (proof SummaryCallProof) MatchesSignature(parameters []SummaryParameter, program []byte) bool {
	if !proof.Valid() || !bytes.Equal(proof.returnExpressionProgram, program) || len(proof.parameters) != len(parameters) {
		return false
	}
	for index, parameter := range parameters {
		stored := proof.parameters[index]
		if stored.Name != parameter.Name || stored.Target != parameter.Target || stored.Kind != parameter.Kind ||
			stored.Ref != parameter.Ref || stored.Optional != parameter.Optional || stored.Default != parameter.Default ||
			!equalInts(stored.Dimensions, parameter.Dimensions) {
			return false
		}
	}
	return true
}

func equalInts(left, right []int) bool {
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
func (proof SummaryCallProof) BatchRoot() string { return proof.batchRoot }
func (proof SummaryCallProof) BatchFingerprint() string {
	if proof.batch.data == nil {
		return ""
	}
	return proof.batch.data.fingerprint
}
func (proof SummaryCallProof) StateSeal() string               { return proof.stateSeal }
func (proof SummaryCallProof) BranchFingerprint() string       { return proof.branchFingerprint }
func (proof SummaryCallProof) CompletionSeal() string          { return proof.completionSeal }
func (proof SummaryCallProof) CertifiesNormalCompletion() bool { return proof.normalCompletion }
func (proof SummaryCallProof) PostFingerprint() string         { return proof.postFingerprint }
func (proof SummaryCallProof) Fingerprint() [sha256.Size]byte  { return proof.seal }

func (proof SummaryCallProof) Seal() string { return hex.EncodeToString(proof.seal[:]) }

// Dependencies returns a copy of the authenticated dependency closure.
func (proof SummaryCallProof) Dependencies() []SummaryDependency {
	return cloneDependencies(proof.dependencies)
}

func (proof SummaryCallProof) BatchDependencies() []SummaryBatchDependency {
	if proof.batch.data == nil {
		return nil
	}
	return cloneBatchDependencies(proof.batch.data.dependencies)
}

func (proof SummaryCallProof) MatchesBatchDependencies(expected []SummaryBatchDependency) bool {
	if !proof.Valid() {
		return false
	}
	actual := proof.BatchDependencies()
	want := cloneBatchDependencies(expected)
	sort.Slice(actual, func(i, j int) bool { return actual[i].Name < actual[j].Name })
	sort.Slice(want, func(i, j int) bool { return want[i].Name < want[j].Name })
	if len(actual) != len(want) {
		return false
	}
	for index := range want {
		if actual[index].Name != want[index].Name || actual[index].Identity != want[index].Identity ||
			actual[index].DefinitionSHA256 != want[index].DefinitionSHA256 || actual[index].Debug != want[index].Debug ||
			!sameStrings(actual[index].Calls, want[index].Calls) {
			return false
		}
	}
	return true
}

func sameStrings(left, right []string) bool {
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

package proof

import (
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func DimDecl(declaration model.DeclarationSyntax, constants map[string]int) (string, []int, bool, bool) {
	if !declaration.Recognized || declaration.Ambiguous {
		return "", nil, false, false
	}
	cmd := declaration.Command
	if cmd == "#LOCALSIZE" || cmd == "#LOCALSSIZE" {
		return localSizeDecl(cmd, declaration.Size, constants)
	}
	if cmd != "#DIM" && cmd != "#DIMS" {
		return "", nil, false, false
	}
	if declaration.Name == "" {
		return "", nil, declaration.Has(model.DeclarationConst), false
	}
	name := declaration.Name
	dims := declarationDimensions(declaration, constants)
	return name, dims, declaration.Has(model.DeclarationConst), true
}

func localSizeDecl(command, size string, constants map[string]int) (string, []int, bool, bool) {
	n, ok := flowir.EvalConstExpr(size, constants)
	if !ok || n < 1 {
		return "", nil, false, false
	}
	if command == "#LOCALSIZE" {
		return "LOCAL", []int{n}, false, true
	}
	return "LOCALS", []int{n}, false, true
}

func declarationDimensions(declaration model.DeclarationSyntax, constants map[string]int) []int {
	dims := make([]int, 0, declaration.DimensionCount)
	declaration.EachDimension(func(p string) bool {
		n, ok := flowir.EvalConstExpr(strings.TrimSpace(p), constants)
		if ok && n >= 0 {
			dims = append(dims, n)
		} else {
			dims = append(dims, 0)
		}
		return true
	})
	if len(dims) != 0 {
		return dims
	}
	if declaration.HasInitializer {
		return []int{InitializerValueCount(declaration)}
	}
	return []int{1}
}

func InitializerValueCount(declaration model.DeclarationSyntax) int {
	valueCount, index := 0, 0
	declaration.EachInitializer(func(value string) bool {
		index++
		if strings.TrimSpace(value) != "" {
			valueCount = index
		}
		return true
	})
	return valueCount
}
func DimHasOption(declaration model.DeclarationSyntax, option model.DeclarationModifier) bool {
	return declaration.Has(option)
}
func ActiveRanges(scopes []map[string]flowir.ValueRange) map[string]flowir.ValueRange {
	out := map[string]flowir.ValueRange{}
	for _, scope := range scopes {
		for name, bounds := range scope {
			out[name] = bounds
		}
	}
	return out
}
func TypedIndexedDimensionSets(
	ir flowir.Statement,
	vars map[string][]int,
	locals map[string]flowir.LocalDecl,
	globals map[string]flowir.GlobalDecl,
	withRanges bool,
	ownerDimensions map[string]map[string][]int,
	policies ...pkpolicy.NamePolicy,
) (map[string][]int, map[string][]int) {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	declared := map[string][]int{}
	var ranged map[string][]int
	if withRanges {
		ranged = map[string][]int{}
	}
	ir.EachCachedIndexUse(func(name string, _ *flowir.Arena, _ []model.ExprID, _ bool) bool {
		setTypedDimensions(flowir.StateName(policy, pkpolicy.NameVariables, name), declared, ranged, vars, locals, globals, ownerDimensions, policy)
		return true
	})
	return declared, ranged
}

func setTypedDimensions(name string, declared, ranged map[string][]int, vars map[string][]int, locals map[string]flowir.LocalDecl, globals map[string]flowir.GlobalDecl, ownerDimensions map[string]map[string][]int, policy pkpolicy.NamePolicy) {
	if base, owner, qualified := storage.SplitQualifiedLocal(name); qualified {
		normalizedBase := flowir.StateName(policy, pkpolicy.NameVariables, base)
		normalizedOwner := flowir.StateName(policy, pkpolicy.NameFunctions, owner)
		if ownerVars, ok := ownerDimensions[normalizedOwner]; ok {
			if dims, ok := ownerVars[normalizedBase]; ok {
				declared[name] = dims
				if ranged != nil {
					ranged[name] = dims
				}
				return
			}
		}
	}
	local, localOK := locals[name]
	global, globalOK := globals[name]
	globalKnown := globalOK && global.Count == 1 && global.Known && !global.Decl.UnknownArray
	if localOK && !local.Ref && !local.UnknownArray {
		declared[name] = local.Dims
	} else if globalKnown {
		declared[name] = global.Decl.Dims
	}
	if ranged == nil {
		return
	}
	if dims, ok := vars[name]; ok {
		ranged[name] = dims
	}
	if globalKnown {
		ranged[name] = global.Decl.Dims
	}
	if !localOK {
		return
	}
	if local.Ref || local.UnknownArray {
		delete(ranged, name)
		return
	}
	ranged[name] = local.Dims
}

func LocalDimensionsFromSemantic(result model.SemanticResult, policy pkpolicy.NamePolicy) map[string]map[string][]int {
	out := map[string]map[string][]int{}
	selectedPaths := map[string]string{}
	for _, function := range result.Functions {
		if !function.Definite || function.Ambiguous {
			continue
		}
		owner, ok := policy.NormalizeDefinition(pkpolicy.NameFunctions, function.Name)
		if ok {
			selectedPaths[owner] = model.NormalizeLazyPath("", function.At.File)
		}
	}
	for _, variable := range result.Variables {
		if variable.Scope != model.VariableLocal && variable.Scope != model.VariableParameter || variable.Function == "" {
			continue
		}
		if !variable.TypeKnown || variable.UnknownArray || variable.Count != 1 {
			continue
		}
		owner, ownerOK := policy.NormalizeDefinition(pkpolicy.NameFunctions, variable.Function)
		name, nameOK := policy.Normalize(pkpolicy.NameVariables, variable.Name)
		if !ownerOK || !nameOK {
			continue
		}
		if _, known := selectedPaths[owner]; !known {
			continue
		}
		if selected := selectedPaths[owner]; selected != "" && model.NormalizeLazyPath("", variable.At.File) != selected {
			continue
		}
		if out[owner] == nil {
			out[owner] = map[string][]int{}
		}
		out[owner][name] = flowir.CloneInts(variable.Dimensions)
	}
	return out
}

type typedIndexContext struct {
	vars      map[string][]int
	locals    map[string]flowir.LocalDecl
	constants map[string]int
}

func CheckTypedVariableIndexes(r *WorkResult, ir flowir.Statement, at flowir.Location, vars map[string][]int, locals map[string]flowir.LocalDecl, constants map[string]int, policies ...pkpolicy.NamePolicy) {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	context := typedIndexContext{vars: vars, locals: locals, constants: constants}
	ir.EachCachedIndexUse(func(name string, arena *flowir.Arena, indices []model.ExprID, character bool) bool {
		checkTypedVariableIndex(r, at, flowir.StateName(policy, pkpolicy.NameVariables, name), arena, indices, character, context)
		return true
	})
}

func CheckTypedConstructedDeclaredIndexes(r *WorkResult, ir flowir.Statement, at flowir.Location, dimensions map[string][]int, constants map[string]int, policies ...pkpolicy.NamePolicy) {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	ir.EachConstructedIndexUse(func(name string, arena *flowir.Arena, indices []model.ExprID, _ bool) bool {
		name = flowir.StateName(policy, pkpolicy.NameVariables, name)
		dims, ok := dimensions[name]
		if !ok {
			return true
		}
		context := typedDeclaredIndexContext{r: r, at: at, statement: 0, name: name, arena: arena, dims: dims, constants: constants}
		for dim, id := range indices {
			if !checkTypedDeclaredIndex(context, id, dim) {
				break
			}
		}
		return true
	})
}

func checkTypedVariableIndex(r *WorkResult, at flowir.Location, name string, arena *flowir.Arena, indices []model.ExprID, character bool, context typedIndexContext) {
	if _, local := context.locals[name]; local {
		return
	}
	dims, ok := context.vars[name]
	if !ok {
		return
	}
	if character && len(indices) > len(dims) {
		indices = indices[1:]
	}
	for dim, id := range indices {
		if dim >= len(dims) {
			break
		}
		n, ok := flowir.EvalConstID(arena, id, context.constants)
		if !ok {
			break
		}
		if size := dims[dim]; size > 0 && (n < 0 || n >= size) {
			Add(r, at, flowreport.Warn, "ERA137", fmt.Sprintf("literal index %d is outside %s dimension %d size %d", n, name, dim+1, size))
		}
	}
}

type ForRangeProof struct {
	Name                   string `json:"-"`
	headerID               model.StatementID
	Source                 *flowcertificate.ForSourceView `json:"-"`
	start, end, step       pkexpr.ExprCertificate
	startIR, endIR, stepIR flowir.OperandIR
	constants              map[string]int
	claims                 []deferredForRangeClaim
	certificateAttempted   bool
	certificateValid       bool
	namePolicy             pkpolicy.NamePolicy
}

type deferredForRangeClaim struct {
	At    flowir.Location `json:"-"`
	Claim proofClaim      `json:"-"`
}

func NewForRangeProof(ir flowir.Statement, constants map[string]int, source *flowcertificate.ForSourceView, policies ...pkpolicy.NamePolicy) *ForRangeProof {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	operands := ir.CachedOperands()
	name, _, ok := ForValueRange(operands, constants)
	if !ok || operands.Len() < 3 {
		return nil
	}
	start, startOK := operands.At(1)
	end, endOK := operands.At(2)
	if !startOK || !endOK || !start.Parsed || !end.Parsed {
		return nil
	}
	var step flowir.OperandIR
	if operands.Len() > 3 {
		var stepOK bool
		step, stepOK = operands.At(3)
		if !stepOK || !step.Parsed {
			return nil
		}
	}
	rangeConstants := snapshotRangeConstants(constants, start, end, step)
	if initial, initialOK := flowir.EvalOperandConst(start, constants); initialOK {
		if rangeConstants == nil {
			rangeConstants = map[string]int{}
		}
		rangeConstants[flowir.StateName(policy, pkpolicy.NameVariables, name)] = initial
	}
	return &ForRangeProof{
		Name: flowir.StateName(policy, pkpolicy.NameVariables, name), headerID: model.StatementID(ir.Index()), Source: source, startIR: start, endIR: end, stepIR: step, namePolicy: policy,
		constants: rangeConstants,
	}
}

func snapshotRangeConstants(constants map[string]int, operands ...flowir.OperandIR) map[string]int {
	var values map[string]int
	var collect func(*flowir.Arena, model.ExprID) bool
	collect = func(arena *flowir.Arena, id model.ExprID) bool {
		if arena == nil || !arena.Contains(id) {
			return false
		}
		node := arena.NodeAt(id)
		switch node.Kind {
		case model.ExprInteger:
			return true
		case model.ExprName:
			name := flowir.StateName(arena.ArenaPolicy(), pkpolicy.NameVariables, arena.SymbolValue(node.Symbol()))
			if value, ok := constants[name]; ok {
				if values == nil {
					values = make(map[string]int)
				}
				values[name] = value
			}
			return true
		case model.ExprUnary:
			return collect(arena, node.Left)
		case model.ExprBinary:
			return collect(arena, node.Left) && collect(arena, node.Right)
		case model.ExprConditional:
			return collect(arena, node.Left) && collect(arena, node.Right) && collect(arena, node.Third)
		default:
			return false
		}
	}
	for _, operand := range operands {
		if operand.Parsed && !collect(operand.Arena, operand.Expression) {
			return CopyConstantScope(nil, constants)
		}
	}
	return values
}

func (p *ForRangeProof) EnsureCertificate() bool {
	if p.certificateAttempted {
		return p.certificateValid
	}
	p.certificateAttempted = true
	state := floweval.MapStateView{Values: affineRangeProofState(nil, p.constants, p.namePolicy), NamePolicy: p.namePolicy}
	certificate := func(operand flowir.OperandIR) (pkexpr.ExprCertificate, bool) {
		return flowcertificate.KernelProofCertificate(floweval.BuildProofCertificate(flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}, state)), true
	}
	p.start, _ = certificate(p.startIR)
	p.end, _ = certificate(p.endIR)
	p.step = pkexpr.ExprCertificate{Nodes: []pkexpr.ExprNode{{}, {
		Kind: pkexpr.ExprInteger, Value: pkvalue.Constant(1), Provenance: pkexpr.LiteralProvenance,
	}}, Root: 1}
	if p.stepIR.Parsed {
		p.step, _ = certificate(p.stepIR)
	}
	p.certificateValid = true
	return true
}

func (p *ForRangeProof) Add(at flowir.Location, claim proofClaim) {
	if p != nil && p.EnsureCertificate() {
		p.claims = append(p.claims, deferredForRangeClaim{At: at, Claim: claim})
	}
}

func (p *ForRangeProof) Flush(r *WorkResult) {
	if p == nil {
		return
	}
	for _, pending := range p.claims {
		pending.Claim.ForRange = p
		if pending.Claim.RangeExecution != nil && pending.Claim.RangeExecution.regions {
			r.DeferredForRanges = append(r.DeferredForRanges, pending)
		} else {
			AddProofClaim(r, pending.At, pending.Claim)
		}
	}
	p.claims = nil
}

func activeForRangeProof(proofs []*ForRangeProof, name string) *ForRangeProof {
	for i := len(proofs) - 1; i >= 0; i-- {
		proof := proofs[i]
		if proof != nil && proof.Name == flowir.StateName(proof.namePolicy, pkpolicy.NameVariables, name) {
			return proof
		}
	}
	return nil
}

func RangeDeclarationEvidence(at flowir.Location, source, name string, dims []int, declaration model.DeclarationSyntax, lookup func(string) (proofsource.ConstDeclarationEvidence, bool)) (proofsource.ArrayDeclarationWitness, bool) {
	// Loader-only VariableSize facts have no source declaration evidence.
	if at.File == "" || at.Line <= 0 || len(dims) == 0 || dims[0] <= 0 || source == "" {
		return proofsource.ArrayDeclarationWitness{}, false
	}
	digest := sha256.Sum256([]byte(source))
	witness := proofsource.ArrayDeclarationWitness{
		Source: source, File: at.File, Line: at.Line, Name: name, Dimension: len(dims), Size: dims[0], Dimensions: flowir.CloneInts(dims), String: declaration.Command == "#DIMS" || declaration.Command == "#LOCALSSIZE", Digest: hex.EncodeToString(digest[:]),
	}
	declaration.EachDimension(func(source string) bool {
		witness.DimensionSources = append(witness.DimensionSources, strings.TrimSpace(source))
		return true
	})
	seen := map[string]bool{}
	for _, source := range witness.DimensionSources {
		identifiers, valid := pkexpr.SourceExpressionIdentifiers(source)
		if !valid {
			continue
		}
		for _, constant := range identifiers {
			if seen[constant] {
				continue
			}
			if evidence, ok := lookup(constant); ok {
				witness.DimensionEvidence = append(witness.DimensionEvidence, evidence)
				seen[constant] = true
			}
		}
	}
	return witness, true
}

func globalRangeDeclarationEvidence(globals map[string]flowir.GlobalDecl, name string, policies ...pkpolicy.NamePolicy) (proofsource.ArrayDeclarationWitness, bool) {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	global, ok := globals[flowir.StateName(policy, pkpolicy.NameVariables, name)]
	if !ok || !global.Known || global.Count != 1 || len(global.Evidence) != 1 {
		return proofsource.ArrayDeclarationWitness{}, false
	}
	declaration := model.ParseDeclarationWithPolicy(global.Evidence[0].Source, flowir.DeclarationSyntaxPolicy(policy))
	return RangeDeclarationEvidence(global.Evidence[0].At, global.Evidence[0].Source, name, global.Decl.Dims, declaration, func(name string) (proofsource.ConstDeclarationEvidence, bool) {
		return GlobalRangeConstantEvidence(globals, name, policy)
	})
}

func GlobalRangeConstantEvidence(globals map[string]flowir.GlobalDecl, name string, policies ...pkpolicy.NamePolicy) (proofsource.ConstDeclarationEvidence, bool) {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	item, ok := globals[flowir.StateName(policy, pkpolicy.NameVariables, name)]
	if !ok || !item.Known || item.Count != 1 || !item.Decl.Constant || !item.ConstKnown || len(item.Evidence) != 1 {
		return proofsource.ConstDeclarationEvidence{}, false
	}
	source := item.Evidence[0]
	digest := sha256.Sum256([]byte(source.Source))
	return proofsource.ConstDeclarationEvidence{
		Identity: fmt.Sprintf("%s:%d", source.At.File, source.At.Line), Source: source.Source,
		SHA256: hex.EncodeToString(digest[:]), Name: name, Value: item.ConstValue,
	}, true
}

type typedRangeIndexContext struct {
	r          *WorkResult
	ir         flowir.Statement
	at         flowir.Location
	vars       map[string][]int
	locals     map[string]flowir.LocalDecl
	ranges     map[string]flowir.ValueRange
	constants  map[string]int
	proofs     []*ForRangeProof
	evidence   map[string]proofsource.ArrayDeclarationWitness
	globals    map[string]flowir.GlobalDecl
	namePolicy pkpolicy.NamePolicy
}

type TypedRangeProofContext struct {
	Proofs     []*ForRangeProof                               `json:"-"`
	Evidence   map[string]proofsource.ArrayDeclarationWitness `json:"-"`
	Globals    map[string]flowir.GlobalDecl                   `json:"-"`
	NamePolicy pkpolicy.NamePolicy                            `json:"-"`
}

func CheckTypedRangeIndexes(r *WorkResult, ir flowir.Statement, at flowir.Location, vars map[string][]int, locals map[string]flowir.LocalDecl, ranges map[string]flowir.ValueRange, constants map[string]int, proofContext TypedRangeProofContext) {
	context := typedRangeIndexContext{
		r: r, ir: ir, at: at, vars: vars, locals: locals, ranges: ranges, constants: constants,
		proofs: proofContext.Proofs, evidence: proofContext.Evidence, globals: proofContext.Globals, namePolicy: proofContext.NamePolicy,
	}
	ordinals := map[string]int{}
	ir.EachCachedIndexUse(func(name string, arena *flowir.Arena, indices []model.ExprID, character bool) bool {
		name = flowir.StateName(context.namePolicy, pkpolicy.NameVariables, name)
		context.Check(name, arena, indices, character, ordinals[name])
		ordinals[name]++
		return true
	})
}

type typedRangeIndexCandidate struct {
	name              string
	indexName         string
	indices           []model.ExprID
	bounds            flowir.ValueRange
	offset, dimension int
	arena             *flowir.Arena
}

func (c typedRangeIndexContext) Check(name string, arena *flowir.Arena, indices []model.ExprID, character bool, ordinal int) {
	candidate, ok := c.Candidate(name, arena, indices, character)
	if !ok || c.Guarded(candidate) {
		return
	}
	c.Add(candidate, ordinal)
}

func (c typedRangeIndexContext) Candidate(name string, arena *flowir.Arena, indices []model.ExprID, character bool) (typedRangeIndexCandidate, bool) {
	dimension, indices, ok := typedRangeIndexDimension(c.vars[name], indices, character)
	if !ok {
		return typedRangeIndexCandidate{}, false
	}
	indexName, bounds, offset, ok := affineRangeIndex(arena, indices[0], c.ranges, c.constants, c.namePolicy)
	if !ok || affineBoundsInRange(bounds, dimension) {
		return typedRangeIndexCandidate{}, false
	}
	return typedRangeIndexCandidate{name: name, indexName: indexName, indices: indices, bounds: bounds, offset: offset, dimension: dimension, arena: arena}, true
}

func typedRangeIndexDimension(dims []int, indices []model.ExprID, character bool) (int, []model.ExprID, bool) {
	if len(dims) == 0 || dims[0] == 0 {
		return 0, nil, false
	}
	if character && len(indices) > len(dims) {
		indices = indices[1:]
	}
	return dims[0], indices, len(indices) > 0
}

func (c typedRangeIndexContext) Guarded(candidate typedRangeIndexCandidate) bool {
	return guardedAffineRangeInBounds(c.ir, candidate.arena, affineGuardContext{
		arrayName: candidate.name, target: candidate.indices[0], bounds: candidate.bounds,
		limit: candidate.dimension, constants: c.constants, namePolicy: c.namePolicy,
	})
}

func (c typedRangeIndexContext) Add(candidate typedRangeIndexCandidate, ordinal int) {
	proof := activeForRangeProof(c.proofs, candidate.indexName)
	array, certified := c.evidence[flowir.StateName(c.namePolicy, pkpolicy.NameVariables, candidate.name)]
	if !certified {
		array, certified = globalRangeDeclarationEvidence(c.globals, candidate.name, c.namePolicy)
	}
	if proof == nil || !certified || array.Size != candidate.dimension {
		return
	}
	execution, eligible := c.Execution(candidate, ordinal, proof)
	if !eligible {
		return
	}
	bounds := candidate.bounds
	if execution != nil {
		bounds = execution.bounds
	}
	display := formatAffineRange(candidate.indexName, candidate.offset)
	message := fmt.Sprintf("FOR range %s..%s can index outside %s size %d", display, display, candidate.name, candidate.dimension)
	claim := proofClaim{
		kind: flowreport.ProofRangeOutOfBounds, value: flowvalue.Interval(bounds.Min, bounds.Max),
		expression: flowir.ExprRef{Arena: candidate.arena, ID: candidate.indices[0]},
		source:     flowir.ExpressionSourceID(candidate.arena, candidate.indices[0]), limit: candidate.dimension, state: floweval.MapStateView{Values: affineRangeProofState(c.ranges, c.constants, c.namePolicy), NamePolicy: c.namePolicy},
		arrayEvidence: array,
		statement:     model.StatementID(c.ir.Index()), summaryOwner: flowir.StatementFunctionOwner(c.ir), RangeExecution: execution,
		code: "ERA164", severity: flowreport.Warn, message: message, proofKind: "rule", facts: []string{message},
	}
	if execution != nil && execution.safe {
		claim.ForRange = proof
		RecordCertifiedRangeSafe(c.r, c.at, claim)
		return
	}
	proof.Add(c.at, claim)
}

func affineRangeProofState(ranges map[string]flowir.ValueRange, constants map[string]int, policies ...pkpolicy.NamePolicy) flowvalue.Env {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	state := make(flowvalue.Env, len(ranges)+len(constants))
	for name, bounds := range ranges {
		state[flowir.StateName(policy, pkpolicy.NameVariables, name)] = flowvalue.Interval(bounds.Min, bounds.Max)
	}
	for name, value := range constants {
		name = flowir.StateName(policy, pkpolicy.NameVariables, name)
		if _, exists := state[name]; !exists {
			state[name] = flowvalue.Constant(value)
		}
	}
	return state
}

func guardedAffineRangeInBounds(ir flowir.Statement, arena *flowir.Arena, context affineGuardContext) bool {
	condition := ir.CachedExpression()
	if !condition.Parsed || condition.Arena != arena {
		return false
	}
	return affineRangeGuardedInBounds(arena, condition.Expression, context)
}

type affineGuardContext struct {
	arrayName  string
	target     model.ExprID
	bounds     flowir.ValueRange
	limit      int
	constants  map[string]int
	namePolicy pkpolicy.NamePolicy
}

func affineRangeGuardedInBounds(arena *flowir.Arena, root model.ExprID, context affineGuardContext) bool {
	if !arena.Contains(root) {
		return false
	}
	node := arena.NodeAt(root)
	if node.Kind == model.ExprBinary && arena.SymbolValue(node.Symbol()) == "&&" &&
		expressionContainsArrayIndex(arena, node.Right, context.arrayName, context.target, context.namePolicy) {
		return affineConjunctionGuardedInBounds(arena, node, context)
	}
	return affineRangeGuardedChildren(arena, node, context)
}

func affineConjunctionGuardedInBounds(arena *flowir.Arena, node model.ExprNode, context affineGuardContext) bool {
	refined, changed := refineIndexRangeTrue(arena, node.Left, context.target, context.bounds, context.constants)
	if changed && affineBoundsInRange(refined, context.limit) {
		return true
	}
	right := context
	right.bounds = refined
	return affineRangeGuardedInBounds(arena, node.Right, right) || affineRangeGuardedInBounds(arena, node.Left, context)
}

func affineRangeGuardedChildren(arena *flowir.Arena, node model.ExprNode, context affineGuardContext) bool {
	switch node.Kind {
	case model.ExprUnary:
		return affineRangeGuardedInBounds(arena, node.Left, context)
	case model.ExprBinary:
		return affineRangeGuardedInBounds(arena, node.Left, context) || affineRangeGuardedInBounds(arena, node.Right, context)
	case model.ExprConditional:
		return affineRangeGuardedInBounds(arena, node.Left, context) ||
			affineRangeGuardedInBounds(arena, node.Right, context) ||
			affineRangeGuardedInBounds(arena, node.Third, context)
	case model.ExprCall, model.ExprArray:
		for _, child := range arena.ArgSpan(node.Left, node.Count) {
			if affineRangeGuardedInBounds(arena, child, context) {
				return true
			}
		}
	}
	return false
}

func refineIndexRangeTrue(arena *flowir.Arena, id, target model.ExprID, bounds flowir.ValueRange, constants map[string]int) (flowir.ValueRange, bool) {
	node := arena.NodeAt(id)
	if node.Kind == model.ExprBinary && arena.SymbolValue(node.Symbol()) == "&&" {
		left, leftChanged := refineIndexRangeTrue(arena, node.Left, target, bounds, constants)
		right, rightChanged := refineIndexRangeTrue(arena, node.Right, target, left, constants)
		return right, leftChanged || rightChanged
	}
	if node.Kind != model.ExprBinary {
		return bounds, false
	}
	op := arena.SymbolValue(node.Symbol())
	term, value := node.Left, node.Right
	if !floweval.SameExprID(arena, term, target) {
		term, value, op = node.Right, node.Left, floweval.ReverseComparison(op)
	}
	constant, constantOK := flowir.EvalConstID(arena, value, constants)
	if !floweval.SameExprID(arena, term, target) || !constantOK {
		return bounds, false
	}
	switch op {
	case ">":
		threshold, ok := flowir.AddChecked(constant, 1)
		if !ok {
			return flowir.ValueRange{Min: 1, Max: 0}, true
		}
		bounds.Min = flowvalue.Higher(bounds.Min, threshold)
	case ">=":
		bounds.Min = flowvalue.Higher(bounds.Min, constant)
	case "<":
		threshold, ok := flowir.SubChecked(constant, 1)
		if !ok {
			return flowir.ValueRange{Min: 1, Max: 0}, true
		}
		bounds.Max = flowvalue.Lower(bounds.Max, threshold)
	case "<=":
		bounds.Max = flowvalue.Lower(bounds.Max, constant)
	case "=", "==":
		bounds.Min, bounds.Max = flowvalue.Higher(bounds.Min, constant), flowvalue.Lower(bounds.Max, constant)
	default:
		return bounds, false
	}
	return bounds, true
}

func affineBoundsInRange(bounds flowir.ValueRange, limit int) bool {
	if bounds.Min > bounds.Max {
		return true
	}
	return bounds.Min >= 0 && bounds.Max < limit
}

func expressionContainsArrayIndex(arena *flowir.Arena, root model.ExprID, arrayName string, target model.ExprID, policies ...pkpolicy.NamePolicy) bool {
	if !arena.Contains(root) {
		return false
	}
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	node := arena.NodeAt(root)
	if node.Kind == model.ExprArray && flowir.StateName(policy, pkpolicy.NameVariables, arena.SymbolValue(node.Symbol())) == arrayName && node.Count > 0 &&
		floweval.SameExprID(arena, arena.ArgumentAt(int(node.Left)), target) {
		return true
	}
	switch node.Kind {
	case model.ExprUnary:
		return expressionContainsArrayIndex(arena, node.Left, arrayName, target, policy)
	case model.ExprBinary:
		return expressionContainsArrayIndex(arena, node.Left, arrayName, target, policy) ||
			expressionContainsArrayIndex(arena, node.Right, arrayName, target, policy)
	case model.ExprConditional:
		return expressionContainsArrayIndex(arena, node.Left, arrayName, target, policy) ||
			expressionContainsArrayIndex(arena, node.Right, arrayName, target, policy) ||
			expressionContainsArrayIndex(arena, node.Third, arrayName, target, policy)
	case model.ExprCall, model.ExprArray:
		for _, child := range arena.ArgSpan(node.Left, node.Count) {
			if expressionContainsArrayIndex(arena, child, arrayName, target, policy) {
				return true
			}
		}
	}
	return false
}

func affineRangeIndex(arena *flowir.Arena, id model.ExprID, ranges map[string]flowir.ValueRange, constants map[string]int, policies ...pkpolicy.NamePolicy) (string, flowir.ValueRange, int, bool) {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	if arena == nil || !arena.Contains(id) {
		return "", flowir.ValueRange{}, 0, false
	}
	node := arena.NodeAt(id)
	name, offset, ok := affineRangeTerm(arena, node, constants, policy)
	if !ok {
		return "", flowir.ValueRange{}, 0, false
	}
	bounds, ok := ranges[name]
	if !ok {
		return "", flowir.ValueRange{}, 0, false
	}
	min, minOK := flowir.AddChecked(bounds.Min, offset)
	max, maxOK := flowir.AddChecked(bounds.Max, offset)
	if !minOK || !maxOK {
		return "", flowir.ValueRange{}, 0, false
	}
	return name, flowir.ValueRange{Min: min, Max: max}, offset, true
}

func affineRangeTerm(arena *flowir.Arena, node model.ExprNode, constants map[string]int, policies ...pkpolicy.NamePolicy) (string, int, bool) {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	if node.Kind == model.ExprName {
		return flowir.StateName(policy, pkpolicy.NameVariables, arena.SymbolValue(node.Symbol())), 0, true
	}
	if node.Kind != model.ExprBinary {
		return "", 0, false
	}
	op := arena.SymbolValue(node.Symbol())
	left, right := arena.NodeAt(node.Left), arena.NodeAt(node.Right)
	if name, offset, ok := affineNamedLeft(arena, left, node.Right, op, constants, policy); ok {
		return name, offset, true
	}
	if name, offset, ok := affineNamedRight(arena, node.Left, right, op, constants, policy); ok {
		return name, offset, true
	}
	return "", 0, false
}

func affineNamedLeft(arena *flowir.Arena, left model.ExprNode, right model.ExprID, op string, constants map[string]int, policies ...pkpolicy.NamePolicy) (string, int, bool) {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	if left.Kind != model.ExprName || (op != "+" && op != "-") {
		return "", 0, false
	}
	offset, ok := flowir.EvalConstID(arena, right, constants)
	if !ok {
		return "", 0, false
	}
	if op == "-" {
		offset, ok = flowir.SubChecked(0, offset)
		if !ok {
			return "", 0, false
		}
	}
	return flowir.StateName(policy, pkpolicy.NameVariables, arena.SymbolValue(left.Symbol())), offset, true
}

func affineNamedRight(arena *flowir.Arena, left model.ExprID, right model.ExprNode, op string, constants map[string]int, policies ...pkpolicy.NamePolicy) (string, int, bool) {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	if op != "+" || right.Kind != model.ExprName {
		return "", 0, false
	}
	offset, ok := flowir.EvalConstID(arena, left, constants)
	if !ok {
		return "", 0, false
	}
	return flowir.StateName(policy, pkpolicy.NameVariables, arena.SymbolValue(right.Symbol())), offset, true
}

func formatAffineRange(name string, offset int) string {
	switch {
	case offset == 0:
		return name
	case offset > 0:
		return fmt.Sprintf("%s+%d", name, offset)
	default:
		return fmt.Sprintf("%s%d", name, offset)
	}
}

func CheckTypedAliasIndexes(r *WorkResult, ir flowir.Statement, at flowir.Location, vars map[string][]int, aliases map[string]map[string]int, policies ...pkpolicy.NamePolicy) {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	ir.EachCachedIndexUse(func(name string, arena *flowir.Arena, indices []model.ExprID, _ bool) bool {
		name = flowir.StateName(policy, pkpolicy.NameVariables, name)
		values, exists := aliases[name]
		dims := vars[name]
		if !exists || len(dims) == 0 {
			return true
		}
		for _, id := range indices {
			node := arena.NodeAt(id)
			if node.Kind != model.ExprName {
				continue
			}
			part := arena.SymbolValue(node.Symbol())
			if index, ok := values[part]; ok && (index < 0 || index >= dims[len(dims)-1]) {
				Add(r, at, flowreport.Warn, "ERA137", fmt.Sprintf("CSV alias %q is outside %s size %d", part, name, dims[len(dims)-1]))
			}
		}
		return true
	})
}

func CheckTypedDeclaredIndexes(r *WorkResult, ir flowir.Statement, at flowir.Location, dimensions map[string][]int, constants map[string]int, policies ...pkpolicy.NamePolicy) {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	ir.EachCachedIndexUse(func(name string, arena *flowir.Arena, indices []model.ExprID, _ bool) bool {
		name = flowir.StateName(policy, pkpolicy.NameVariables, name)
		dims, ok := dimensions[name]
		if !ok {
			return true
		}
		context := typedDeclaredIndexContext{r: r, at: at, statement: model.StatementID(ir.Index()), name: name, arena: arena, dims: dims, constants: constants}
		for dim, id := range indices {
			if !checkTypedDeclaredIndex(context, id, dim) {
				break
			}
		}
		return true
	})
}

type typedDeclaredIndexContext struct {
	r         *WorkResult
	at        flowir.Location
	statement model.StatementID
	name      string
	arena     *flowir.Arena
	dims      []int
	constants map[string]int
}

func checkTypedDeclaredIndex(context typedDeclaredIndexContext, id model.ExprID, dim int) bool {
	n, ok := flowir.EvalConstID(context.arena, id, context.constants)
	if !ok {
		return false
	}
	size := -1
	if dim < len(context.dims) {
		size = context.dims[dim]
	}
	if size == 0 {
		return true
	}
	if size < 0 {
		context.Report(fmt.Sprintf("%s has no dimension %d", context.name, dim+1))
		return true
	}
	if n < 0 || n >= size {
		context.Report(literalDeclaredIndexMessage(n, context.name, dim+1, size))
	}
	return true
}

func literalDeclaredIndexMessage(index int, name string, dimension, size int) string {
	return fmt.Sprintf("literal index %d is outside declared %s dimension %d size %d", index, name, dimension, size)
}

func (c typedDeclaredIndexContext) Report(message string) {
	if c.statement == 0 {
		Add(c.r, c.at, flowreport.Warn, "ERA138", message)
		return
	}
	c.r.RuntimeChecks = append(c.r.RuntimeChecks, model.RuntimeDiagnostic{
		Statement: c.statement, Candidate: model.DiagnosticCandidate{
			At: model.Location{File: c.at.File, Line: c.at.Line, Column: c.at.Column}, Code: "ERA138", Message: message,
		},
	})
}

func RangeIndexExecutionCertain(stack []flowcfg.Block, at flowir.Location) bool {
	for _, b := range stack {
		if b.At == at {
			continue
		}
		switch b.Kind {
		case "SELECTCASE", "WHILE", "REPEAT", "CATCH":
			return false
		}
	}
	return true
}

func ForValueRange(operands flowir.OperandView, constants map[string]int) (string, flowir.ValueRange, bool) {
	if operands.Len() < 3 {
		return "", flowir.ValueRange{}, false
	}
	first, _ := operands.At(0)
	name, ok := forCounterValueName(first, constants)
	if !ok {
		return "", flowir.ValueRange{}, false
	}
	startOperand, _ := operands.At(1)
	endOperand, _ := operands.At(2)
	start, startOK := flowir.EvalOperandConst(startOperand, constants)
	initialized := constants
	if startOK {
		initialized = CopyConstantScope(nil, constants)
		initialized[name] = start
	}
	end, endOK := flowir.EvalOperandConst(endOperand, initialized)
	step, stepOK := 1, true
	if operands.Len() > 3 {
		stepOperand, _ := operands.At(3)
		step, stepOK = flowir.EvalOperandConst(stepOperand, initialized)
	}
	if !startOK || !endOK || !stepOK || step == 0 || step > 0 && start >= end || step < 0 && start <= end {
		return "", flowir.ValueRange{}, false
	}
	if step > 0 {
		distance, ok := flowir.SubChecked(end, start)
		if !ok {
			return "", flowir.ValueRange{}, false
		}
		distance, ok = flowir.SubChecked(distance, 1)
		if !ok {
			return "", flowir.ValueRange{}, false
		}
		offset, ok := flowir.MulChecked(distance/step, step)
		if !ok {
			return "", flowir.ValueRange{}, false
		}
		last, ok := flowir.AddChecked(start, offset)
		if !ok {
			return "", flowir.ValueRange{}, false
		}
		return name, flowir.ValueRange{Min: start, Max: last}, true
	}
	if step == flowir.IntMin() {
		return "", flowir.ValueRange{}, false
	}
	distance, ok := flowir.SubChecked(start, end)
	if !ok {
		return "", flowir.ValueRange{}, false
	}
	distance, ok = flowir.SubChecked(distance, 1)
	if !ok {
		return "", flowir.ValueRange{}, false
	}
	magnitude := -step
	offset, ok := flowir.MulChecked(distance/magnitude, magnitude)
	if !ok {
		return "", flowir.ValueRange{}, false
	}
	last, ok := flowir.SubChecked(start, offset)
	if !ok {
		return "", flowir.ValueRange{}, false
	}
	return name, flowir.ValueRange{Min: last, Max: start}, true
}

func forCounterValueName(first flowir.OperandIR, constants map[string]int) (string, bool) {
	node, ok := first.Node()
	if !ok {
		return "", false
	}
	switch node.Kind {
	case model.ExprName:
		name := strings.TrimSpace(first.Name())
		return name, name != ""
	case model.ExprArray:
		if node.Count != 1 || strings.TrimSpace(first.Name()) == "" {
			return "", false
		}
		index, indexOK := flowir.EvalConstID(first.Arena, first.Arena.ArgumentAt(int(node.Left)), constants)
		if !indexOK || index != 0 {
			return "", false
		}
		return strings.TrimSpace(first.Name()), true
	default:
		return "", false
	}
}

func isCharacterVariable(name string) bool {
	return model.IsCharacterVariable(name)
}

func typedFormCall(ir flowir.Statement, command string, constants map[string]int) (string, string, bool, []string, bool) {
	target, parts, arguments, ok := ir.CachedFormTarget()
	if !ok || target.Operation == model.FormOperationGoto || !target.Complete || target.Ambiguous {
		return "", "", false, nil, false
	}
	name, ok := resolveTypedFormName(ir, parts, constants)
	if !ok {
		return "", "", false, nil, false
	}
	op := ""
	switch target.Operation {
	case model.FormOperationCall:
		op = "CALL"
	case model.FormOperationCallF:
		op = "CALLF"
	case model.FormOperationJump:
		op = "JUMP"
	default:
		return "", "", false, nil, false
	}
	if strings.HasPrefix(command, "TRY") {
		op = "TRY" + op
	}
	args := make([]string, 0, arguments.Len())
	arguments.Each(func(operand flowir.OperandIR) bool {
		args = append(args, operand.Source())
		return true
	})
	return name, op, target.Optional, args, true
}

func typedFormGoto(ir flowir.Statement, constants map[string]int) (string, bool, bool) {
	target, parts, _, ok := ir.CachedFormTarget()
	if !ok || target.Operation != model.FormOperationGoto || !target.Complete || target.Ambiguous {
		return "", false, false
	}
	name, ok := resolveTypedFormName(ir, parts, constants)
	return name, target.Optional, ok
}

func resolveTypedFormName(ir flowir.Statement, parts []model.FormPartRecord, constants map[string]int) (string, bool) {
	if ir.Model == nil {
		return "", false
	}
	var out strings.Builder
	for _, part := range parts {
		if part.Expression == 0 {
			out.WriteString(ir.Model.Reader.Text(part.Text))
			continue
		}
		operand, ok := ir.Model.Reader.Operand(part.Expression)
		if !ok || !operand.Parsed() {
			return "", false
		}
		value, ok := flowir.EvalConstID(ir.Model.Arena, operand.Expr, constants)
		if !ok {
			return "", false
		}
		out.WriteString(strconv.Itoa(value))
	}
	name := flowir.FirstTargetSource(out.String())
	return name, name != ""
}

func formNameParts(source string) (string, string) {
	scanner := formNameScanner{}
	for i, c := range source {
		if c == '%' && floweval.FormModuloPercent(source, i) {
			continue
		}
		if scanner.Consume(c) {
			continue
		}
		if c == '(' || c == ',' || unicode.IsSpace(c) {
			return strings.TrimSpace(source[:i]), source[i:]
		}
	}
	return strings.TrimSpace(source), ""
}

type formNameScanner struct {
	depth                    int
	percent, quoted, escaped bool
}

func (s *formNameScanner) Consume(c rune) bool {
	if s.quoted {
		return s.ConsumeQuoted(c)
	}
	if c == '"' {
		s.quoted = true
		return true
	}
	if c == '%' && s.depth == 0 {
		s.percent = !s.percent
		return true
	}
	if s.percent {
		return true
	}
	if c == '{' {
		s.depth++
		return true
	}
	if c == '}' && s.depth > 0 {
		s.depth--
		return true
	}
	return s.depth > 0
}

func (s *formNameScanner) ConsumeQuoted(c rune) bool {
	if s.escaped {
		s.escaped = false
		return true
	}
	if c == '\\' {
		s.escaped = true
		return true
	}
	if c == '"' {
		s.quoted = false
	}
	return true
}
func IsSIFStatement(st flowir.SyntaxStatement, cmd string) bool {
	if st.Kind == model.StatementFunction || st.Kind == model.StatementLabel || strings.HasPrefix(cmd, "#") || flowir.IsPartialCommand(cmd) {
		return false
	}
	return cmd != "" && cmd != "SKIPSTART" && cmd != "SKIPEND"
}

func LiteralIndex(s string) (string, int, bool) {
	i := strings.LastIndex(s, ":")
	if i < 1 {
		return "", 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(s[i+1:]))
	if err != nil {
		return "", 0, false
	}
	return strings.TrimSpace(s[:i]), n, true
}
func ApplyFunctionHeader(f *flowir.Function, header model.FunctionHeader, policies ...pkpolicy.NamePolicy) {
	f.HasSignature = header.HasSignature
	f.ParamNames = make([]string, len(header.Parameters))
	f.ParamTargets = make([]string, len(header.Parameters))
	f.ParamTerms = make([]string, len(header.Parameters))
	f.ParamStrings = make([]bool, len(header.Parameters))
	f.ParamTypeKnown = make([]bool, len(header.Parameters))
	f.ParamBindingUnknown = make([]bool, len(header.Parameters))
	f.ParamAssignable = make([]bool, len(header.Parameters))
	f.ParamOptional = make([]bool, len(header.Parameters))
	f.ParamDefaults = make([]string, len(header.Parameters))
	for i, parameter := range header.Parameters {
		f.ParamNames[i] = parameter.Name
		f.ParamTargets[i] = normalizeFormalTarget(parameter.Term, parameter.Name, policies...)
		f.ParamTerms[i] = parameter.Term
		f.ParamStrings[i] = parameter.String
		f.ParamTypeKnown[i] = parameter.TypeKnown
		f.ParamBindingUnknown[i] = parameter.BindingUnknown
		f.ParamAssignable[i] = parameter.Assignable
		f.ParamDefaults[i] = parameter.Default
		f.ParamOptional[i] = parameter.Optional
	}
}

func normalizeFormalTarget(term, name string, policies ...pkpolicy.NamePolicy) string {
	target := strings.TrimSpace(term)
	if target == "" {
		target = strings.TrimSpace(name)
	}
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	if normalized, ok := policy.Normalize(pkpolicy.NameVariables, target); ok {
		target = normalized
	} else {
		target = flowir.Key(target)
	}
	if !strings.Contains(target, ":") {
		target += ":0"
	}
	return target
}

func CheckFunctionParamDeclarationsIn(
	r *WorkResult,
	f flowir.Function,
	constants func(string) bool,
	context floweval.ExpressionStringTypeContext,
	stringIndex func(string, int, string) bool,
) {
	if !f.Definite || f.Ambiguous {
		return
	}
	var local [8]model.FunctionParameter
	parameters := modelFunctionParameters(local[:0], f)
	builtin := func(rawName string) bool {
		name, ok := context.Policy.Normalize(pkpolicy.NameFunctions, rawName)
		if !ok {
			return false
		}
		if _, shadowed := context.Funcs[name]; shadowed {
			return false
		}
		spec, ok := flowir.BuiltinSpecForPolicy(context.Policy, rawName)
		return ok && spec.Kind&contracts.BuiltinMethod != 0 && spec.Foldable &&
			contracts.BuiltinMethodSemanticsAvailable(spec, context.Engine)
	}
	addSemanticIssues(r, contracts.CheckFunctionParametersWithConstantLookupAndBuiltinForEngineAndStringIndex(
		flowir.ModelLocation(f.At), parameters, constants, builtin, context.Engine,
		stringIndex,
	))
}

func FormalConstantValues(base map[string]int, locals map[string]flowir.LocalDecl, globals map[string]flowir.GlobalDecl, policies ...pkpolicy.NamePolicy) func(string) bool {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	return func(name string) bool {
		name = flowir.StateName(policy, pkpolicy.NameVariables, name)
		if name == "" {
			return false
		}
		if declaration, known := locals[name]; known {
			return declaration.Constant
		}
		if _, known := base[name]; known {
			return true
		}
		if declaration, known := globals[name]; known && declaration.Count == 1 && declaration.Known && declaration.Decl.Constant {
			return true
		}
		itemPrice := flowir.StateName(policy, pkpolicy.NameVariables, "ITEMPRICE")
		return itemPrice != "" && name == itemPrice
	}
}

func FormalStringIndexDeclaration(name string, locals map[string]flowir.LocalDecl, globals map[string]flowir.GlobalDecl, policy pkpolicy.NamePolicy) (model.ValueDeclaration, bool) {
	name = flowir.StateName(policy, pkpolicy.NameVariables, name)
	if name == "" {
		return model.ValueDeclaration{}, false
	}
	if declaration, ok := locals[name]; ok {
		return modelValueDeclaration(declaration), true
	}
	if declaration, ok := globals[name]; ok {
		value := modelValueDeclaration(declaration.Decl)
		value.UnknownArray = value.UnknownArray || !declaration.Known
		return value, true
	}
	return model.ValueDeclaration{}, false
}

func modelFunctionParameters(dst []model.FunctionParameter, f flowir.Function) []model.FunctionParameter {
	if cap(dst) < len(f.ParamNames) {
		dst = make([]model.FunctionParameter, len(f.ParamNames))
	} else {
		dst = dst[:len(f.ParamNames)]
	}
	parameters := dst
	for i := range parameters {
		parameters[i] = model.FunctionParameter{
			Name: f.ParamNames[i], Term: f.ParamTerms[i], Default: f.ParamDefaults[i],
			Assignable: f.ParamAssignable[i], Constant: f.ParamConst[i], Ref: f.ParamRefs[i],
			Private: f.ParamPrivate[i], String: f.ParamStrings[i], TypeKnown: f.ParamTypeKnown[i],
		}
		if i < len(f.ParamBindingUnknown) {
			parameters[i].BindingUnknown = f.ParamBindingUnknown[i]
		}
	}
	return parameters
}

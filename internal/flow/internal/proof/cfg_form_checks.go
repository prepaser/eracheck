package proof

import (
	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	"strconv"
	"strings"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func abstractFormCalls(
	nodes []flowcfg.Node,
	states flowcfg.States,
	functionName string,
	retained, scratch *flowir.Arena,
	available map[string]bool,
	authority *runtimeFactLineageVerifier,
	contexts ...*flowcertificate.FormCache,
) []flowcall.Call {
	var form *flowcertificate.FormCache
	if len(contexts) != 0 {
		form = contexts[0]
	}
	if form == nil {
		form = flowcertificate.NewFormContext()
	}
	var calls []flowcall.Call
	if retained == nil {
		retained = flowir.NewExprArena()
	}
	if scratch == nil {
		scratch = flowir.NewExprArena()
	}
	for i, node := range nodes {
		if flowcfg.CfgNodeIR(node).UncertainOperands() {
			continue
		}
		if i >= states.Len() {
			break
		}
		state, reached := states.Reader(i)
		if !reached {
			continue
		}
		if current, ok := abstractFormCallReaderModeWithContext(
			node, state, functionName, retained, scratch, form, true, authority,
		); ok {
			current.TargetDefined = available != nil && available[current.Target]
			current.TargetDefinite = current.TargetDefined
			calls = append(calls, current)
		}
	}
	return calls
}

func abstractFormCallReaderIn(
	node flowcfg.Node,
	state flowstate.Reader,
	functionName string,
	actualsArena, scratch *flowir.Arena,
	contexts ...*flowcertificate.FormCache,
) (flowcall.Call, bool) {
	return abstractFormCallReaderModeWithContext(node, state, functionName, actualsArena, scratch, firstFormContext(contexts), true)
}

func abstractFormCallReaderTransientIn(
	node flowcfg.Node,
	state flowstate.Reader,
	functionName string,
	actualsArena, scratch *flowir.Arena,
	contexts ...*flowcertificate.FormCache,
) (flowcall.Call, bool) {
	return abstractFormCallReaderModeWithContext(node, state, functionName, actualsArena, scratch, firstFormContext(contexts), false)
}

func abstractFormCallReaderModeWithContext(
	node flowcfg.Node,
	state flowstate.Reader,
	functionName string,
	actualsArena, scratch *flowir.Arena,
	ctx *flowcertificate.FormCache,
	owned bool,
	authorities ...*runtimeFactLineageVerifier,
) (flowcall.Call, bool) {
	if ctx == nil {
		ctx = flowcertificate.NewFormContext()
	}
	if flowcfg.CfgNodeIR(node).UncertainOperands() {
		return flowcall.Call{}, false
	}
	if !flowstate.FormTargetReaderSupported(state) {
		return flowcall.Call{}, false
	}
	ir := flowcfg.CfgNodeIR(node)
	if !compactSummaryFormTarget(node.Operands()) {
		return flowcall.Call{}, false
	}
	targetID, targetForm, parts, arguments, typed := ir.CachedFormTargetIdentity()
	if !typed {
		return flowcall.Call{}, false
	}
	if node.TargetName() != "" || !flowir.ValidTypedFormCall(targetForm, node.Command()) {
		return flowcall.Call{}, false
	}
	if scratch == nil {
		return flowcall.Call{}, false
	}
	recording := &floweval.RecordingStateReader{Source: state, Facts: ctx.FormFacts[:0]}
	defer func() { ctx.FormFacts = recording.Facts }()
	resolved, ok := resolveAbstractTypedFormName(ir, parts, recording)
	if !ok {
		return flowcall.Call{}, false
	}
	target := resolvedFormTargetReference(ir.NamePolicy(), pkpolicy.NameFunctions, resolved)
	if target == "" {
		return flowcall.Call{}, false
	}
	normalizedTarget := flowir.FunctionReferenceName(ir.NamePolicy(), target)
	if normalizedTarget == "" {
		return flowcall.Call{}, false
	}
	if !verifyCompactFormTargetFactsWithProfileContext(model.StatementID(ir.Index()), target, node.Operands(), recording.Facts, ctx, flowcertificate.KernelProofProfile(state), ir.NamePolicy()) {
		return flowcall.Call{}, false
	}
	var seed *flowcall.FormTargetSeed
	if owned {
		proof := recording.Proof(node.Operands(), target, node.Command())
		if len(authorities) > 0 && authorities[0] != nil && authorities[0].proof != nil {
			proof = authorities[0].ExistingFormTargetProof(node, target, recording.Facts)
			if proof == nil {
				proof = authorities[0].FormTargetProof(node, target, recording.Facts)
			}
			if proof == nil {
				return flowcall.Call{}, false
			}
		}
		seed = &flowcall.FormTargetSeed{
			Statement: model.StatementID(ir.Index()), TargetID: targetID,
			Operation: targetForm.Operation, Proof: proof,
		}
	}
	op := flowir.TypedFormOperation(targetForm.Operation, targetForm.Optional)
	args := make([]string, 0, arguments.Len())
	arguments.Each(func(operand flowir.OperandIR) bool {
		args = append(args, operand.Source())
		return true
	})
	argStrings, argKnown := floweval.ArgumentTypes(args, nil, nil)
	if actualsArena != nil {
		actualsArena.NamePolicy = flowstate.ReaderIdentifierPolicy(state)
	}
	return flowcall.Call{
		Target: normalizedTarget, Fn: functionName, Op: op, Optional: targetForm.Optional, Args: args,
		FormSeed:   seed,
		Actuals:    floweval.TypedActualsIn(actualsArena, args),
		ArgStrings: argStrings, ArgKnown: argKnown, At: node.Location(),
	}, true
}

func firstFormContext(contexts []*flowcertificate.FormCache) *flowcertificate.FormCache {
	if len(contexts) != 0 && contexts[0] != nil {
		return contexts[0]
	}
	return flowcertificate.NewFormContext()
}

func resolvedFormTargetReference(policy pkpolicy.NamePolicy, namespace pkpolicy.NameNamespace, resolved string) string {
	if model.TrimSyntaxSpace(resolved, model.DefaultSyntaxPolicy()) != resolved {
		return ""
	}
	if !model.IsFunctionIdentifier(resolved) {
		return ""
	}
	if namespace == pkpolicy.NameFunctions {
		return flowir.FunctionReferenceName(policy, resolved)
	}
	value, ok := policy.Normalize(namespace, resolved)
	if !ok {
		return ""
	}
	return value
}

func verifyCompactFormTargetFactsWithProfile(
	statement model.StatementID,
	target, source string,
	facts []application.FormFact,
	cache *flowcertificate.FormCache,
	profile pkvalue.EngineProfile,
	policies ...pkpolicy.NamePolicy,
) bool {
	return verifyCompactFormTargetFactsWithProfileContext(statement, target, source, facts, cache, profile, policies...)
}

func verifyCompactFormTargetFactsWithProfileContext(
	statement model.StatementID,
	target, source string,
	facts []application.FormFact,
	cache *flowcertificate.FormCache,
	profile pkvalue.EngineProfile,
	policies ...pkpolicy.NamePolicy,
) bool {
	var policy pkpolicy.NamePolicy
	if cache != nil {
		policy = cache.Policy(policy)
	}
	if len(policies) != 0 {
		policy = policies[0]
		if cache != nil {
			cache.NamePolicy = policy
		}
	}
	fingerprint, valid := application.FormTargetFactsFingerprint(facts, policy)
	if !valid {
		return false
	}
	key := flowcertificate.FormVerificationKey{
		Statement: statement, Target: target, Source: source, Proof: fingerprint,
		Policy: policy.Revision(), Profile: profile,
	}
	if cache != nil && cache.FormProofs != nil {
		if cached, ok := cache.FormProofs[key]; ok {
			return cached
		}
	}
	var verified bool
	if cache != nil {
		verified = cache.FormVerifier.VerifyCanonicalWithProfile(source, target, facts, profile, policy)
	} else {
		verified = application.VerifyCanonicalFormTargetFactsWithProfile(source, target, facts, profile, policy)
	}
	if cache != nil {
		if cache.FormProofs == nil {
			cache.FormProofs = map[flowcertificate.FormVerificationKey]bool{}
		}
		cache.FormProofs[key] = verified
	}
	return verified
}

func resolveAbstractTypedFormName(
	ir flowir.Statement,
	parts []model.FormPartRecord,
	state flowstate.Reader,
) (string, bool) {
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
		value := floweval.EvalAbstractReaderID(ir.Model.Arena, operand.Expr, state)
		switch {
		case value.IsConstant():
			out.WriteString(strconv.Itoa(value.Min))
		case value.Kind == flowvalue.StringValue:
			out.WriteString(value.Text)
		default:
			return "", false
		}
	}
	return out.String(), true
}

func compactSummaryFormTarget(source string) bool {
	name, _ := formNameParts(source)
	return strings.ContainsAny(name, "{%")
}

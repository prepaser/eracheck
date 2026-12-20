package proof

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/proofkernel/claims"
	pkform "github.com/prepaser/eracheck/internal/proofkernel/form"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

// Bindings belong to a single propagation round. Each target proof already
// authenticated the reads used to compute its name at this node.
type verifiedFormBinding struct {
	target string
	facts  []application.FormFact
}

func (b verifiedFormBinding) proves(name string, value flowvalue.Value) bool {
	for _, fact := range b.facts {
		if fact.Name == name && fact.Present && fact.Value == flowcertificate.KernelProofValue(value) && fact.Auth == flowcertificate.ProofFactAuthentication(value) {
			return true
		}
	}
	return false
}

func abstractFormCalls(
	nodes []flowcfg.Node,
	states flowcfg.States,
	functionName string,
	retained, scratch *flowir.Arena,
	available map[string]bool, closed bool,
	authority *runtimeFactLineageVerifier,
	form *flowcertificate.FormCache,
) []flowcall.Call {
	if form == nil {
		form = flowcertificate.NewFormContext()
	}
	var calls []flowcall.Call
	var sites []formCallSite
	var skipped flowstate.Reader
	batch := formProofBatch{verifier: authority}
	if retained == nil {
		retained = flowir.NewExprArena()
	}
	if scratch == nil {
		scratch = flowir.NewExprArena()
	}
	for i, node := range nodes {
		if flowcfg.CfgNodeIR(node).UncertainOperands() {
			skipped = nil
			continue
		}
		if i >= states.Len() {
			break
		}
		state, reached := states.Reader(i)
		if !reached {
			continue
		}
		current, ok := abstractFormCallReaderModeWithContext(node, state, functionName, retained, scratch, form, true)
		site := formCallSite{node: i}
		plan := node.Plan()
		sequential := plan.Call == contracts.CallForm && !plan.TailCall && !plan.ConditionalCall
		if !ok && skipped != nil && sequential {
			// Use the pre-call state only to propose a target. The sequence
			// verifier checks every intervening statement and call.
			current, ok = abstractFormCallReaderModeWithContext(node, skipped, functionName, retained, scratch, form, true)
			site.tentative = true
		}
		if !ok {
			continue
		}
		current.TargetDefined = available[current.Target]
		current.TargetDefinite = current.TargetDefined
		if !site.tentative && closed && authority.proof != nil && sequential && plan.OptionalCall && !current.TargetDefined {
			skipped = state
		}
		sites = append(sites, site)
		calls = append(calls, current)
	}
	if authority.proof != nil && len(calls) != 0 {
		batch.verifyCalls(sites, calls, closed)
	}
	resolved := calls[:0]
	for i, call := range calls {
		if call.FormSeed.Proof == nil {
			continue
		}
		if authority.lineage.formTargets == nil {
			authority.lineage.formTargets = make(map[int]verifiedFormBinding)
		}
		binding := verifiedFormBinding{target: call.Target}
		if authority.proof != nil {
			binding.facts = call.FormSeed.Proof.Facts
		}
		authority.lineage.formTargets[sites[i].node] = binding
		resolved = append(resolved, call)
	}
	clear(calls[len(resolved):])
	return resolved
}

type formCallSite struct {
	node      int
	request   int
	tentative bool
}

func (b *formProofBatch) verifyCalls(sites []formCallSite, calls []flowcall.Call, closed bool) {
	v := b.verifier
	requests := make([]claims.FormCallInput, 0, len(calls))
	next := 0
	pending := 0
	for i, call := range calls {
		seed := call.FormSeed
		facts := seed.Proof.Facts
		seed.Proof = nil
		if !sites[i].tentative {
			seed.Proof = b.existing(sites[i].node, call.Target, facts)
		}
		if seed.Proof == nil {
			pending++
		}
		for ; next < sites[i].node; next++ {
			node := v.nodes[next]
			if node.TargetName() == "" || flowcfg.CfgNodeIR(node).UncertainOperands() {
				continue
			}
			plan := node.Plan()
			if plan.Call != contracts.CallStatic && plan.Call != contracts.CallForm || plan.TailCall || plan.ConditionalCall {
				continue
			}
			name := flowir.FunctionReferenceName(v.proof.NamePolicy, node.TargetName())
			summary := v.effects[name]
			requests = append(requests, claims.FormCallInput{Node: next, Target: name, Token: summary.PreservationToken, Revision: summary.SourceRevision})
		}
		next++
		sites[i].request = len(requests)
		summary := v.effects[call.Target]
		requests = append(requests, claims.FormCallInput{Node: sites[i].node, Target: call.Target, Facts: facts, Token: summary.PreservationToken, Revision: summary.SourceRevision})
	}
	if pending == 0 {
		return
	}
	cfg := graph.CFGCertificate{
		Nodes: v.SourceNodes(), ClosedProfile: closed, FunctionIdentity: flowir.StatementFunctionIdentity(flowcfg.CfgNodeIR(v.nodes[sites[0].node])),
		NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile, Authority: v.proof.CfgAuthority,
	}
	proofs := claims.IssueFormCallSequence(cfg, requests)
	for i, site := range sites {
		seed := calls[i].FormSeed
		if seed.Proof != nil {
			continue
		}
		seed.Proof = proofs[site.request]
		if seed.Proof == nil && !site.tentative {
			request := requests[site.request]
			b.add(site.node, request.Target, request.Facts, &seed.Proof)
		}
	}
	b.flush()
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
	targetID, targetForm, parts, arguments, typed := ir.CachedFormTargetIdentity()
	if !typed || !formTargetHasDynamicPart(parts) {
		return flowcall.Call{}, false
	}
	// A conditional can have a fixed target but still evaluate a runtime selector.
	if targetForm.Structured {
		if !flowir.ValidStructuredFormCall(targetForm, node.Command()) {
			return flowcall.Call{}, false
		}
	} else if node.TargetName() != "" || !flowir.ValidTypedFormCall(targetForm, node.Command()) {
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
	if normalizedTarget == "" || node.TargetName() != "" && normalizedTarget != flowir.FunctionReferenceName(ir.NamePolicy(), node.TargetName()) {
		return flowcall.Call{}, false
	}
	if !verifyCompactFormTargetFactsWithProfileContext(model.StatementID(ir.Index()), target, node.Operands(), recording.Facts, ctx, flowcertificate.KernelProofProfile(state), ir.NamePolicy()) {
		return flowcall.Call{}, false
	}
	var seed *flowcall.FormTargetSeed
	if owned {
		proof := recording.Proof(node.Operands(), target, node.Command())
		seed = &flowcall.FormTargetSeed{
			Statement: model.StatementID(ir.Index()), TargetID: targetID,
			Operation: targetForm.Operation, Proof: proof,
		}
	}
	op := flowir.TypedFormOperation(targetForm.Operation, targetForm.Optional)
	policy := flowstate.ReaderIdentifierPolicy(state)
	if actualsArena != nil {
		actualsArena.NamePolicy = policy
	}
	args := make([]string, 0, arguments.Len())
	actuals := make([]flowir.ActualIR, 0, arguments.Len())
	arguments.Each(func(operand flowir.OperandIR) bool {
		source := operand.Source()
		args = append(args, source)
		if !operand.Parsed || operand.Arena.ArenaPolicy().Effective() != policy.Effective() {
			operand = flowir.NewOperandIRIn(actualsArena, source)
		}
		actuals = append(actuals, flowir.ActualIR{Value: floweval.ClassifyActual(operand), Parsed: operand.Parsed})
		return true
	})
	return flowcall.Call{
		Target: normalizedTarget, Fn: functionName, Op: op, Optional: targetForm.Optional, Args: args,
		Statement: model.StatementID(ir.Index()),
		FormSeed:  seed,
		Actuals:   actuals,
		At:        node.Location(),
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
	selected := model.FormAlways
	for _, part := range parts {
		if part.Branch == model.FormCondition {
			if part.Expression == 0 {
				return "", false
			}
			operand, ok := ir.Model.Reader.Operand(part.Expression)
			if !ok || !operand.Parsed() {
				return "", false
			}
			value := floweval.EvalAbstractReaderID(ir.Model.Arena, operand.Expr, state)
			if !value.IsConstant() {
				return "", false
			}
			selected = model.FormElse
			if value.Min != 0 {
				selected = model.FormThen
			}
			continue
		}
		if part.Branch != model.FormAlways && part.Branch != selected {
			continue
		}
		if part.Expression == 0 {
			out.WriteString(ir.Model.Reader.Text(part.Text))
			continue
		}
		operand, ok := ir.Model.Reader.Operand(part.Expression)
		if !ok || !operand.Parsed() {
			return "", false
		}
		value := floweval.EvalAbstractReaderID(ir.Model.Arena, operand.Expr, state)
		text, known := pkform.FieldText(part.Numeric, flowcertificate.KernelProofValue(value))
		if !known {
			return "", false
		}
		out.WriteString(text)
	}
	return out.String(), true
}

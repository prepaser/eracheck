package proof

import (
	gate2 "github.com/prepaser/eracheck/internal/proofkernel/summary/gate"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	"crypto/sha256"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	"github.com/prepaser/eracheck/internal/model"

	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"

	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
)

func (c *Era200AuditCollector) LiteralArgumentGate(
	conditionIndex int,
	condition,
	first, last flowir.Location,
	region unreachableRegion,
	nodes []flowcfg.Node,
	gate gate2.ParameterizedReturnGate,
) {
	if c == nil || c.Selection != nil && !c.Selection.ERA200 {
		return
	}
	evidence := gate.Evidence()
	helpers := make([]string, 0, len(evidence.Helpers))
	for _, helper := range evidence.Helpers {
		helpers = append(helpers, helper.Target+"@"+helper.Identity+"#"+helper.SHA256)
	}
	helperEvidence := strings.Join(helpers, ",")
	if helperEvidence == "" {
		helperEvidence = "none"
	}
	function := auditFunctionName(nodes, conditionIndex)
	if function == "" && len(region.indexes) != 0 {
		function = auditFunctionName(nodes, region.indexes[0])
	}
	c.Records = append(c.Records, flowreport.ERA200AuditRecord{
		File: first.File, Function: function, Line: first.Line, Column: first.Column,
		Variant: flowreport.ERA200AuditLiteralArgumentGate, Result: "false", Cause: "certified-gate",
		Dependencies: []string{}, Origins: []flowreport.ERA200AuditOrigin{}, RegionStatements: len(region.indexes),
		RegionFirstLine: first.Line, RegionLastLine: last.Line, ConditionLine: condition.Line, Target: evidence.Target, Actual: 0,
		Definition: evidence.DefinitionIdentity, DefinitionSHA256: evidence.DefinitionSHA256,
		HelperEvidence: helperEvidence,
	})
}

type proofOutcomeCounts struct {
	records, submitted, preClaim, emitted, verificationSuppressed uint64
}

type Era200AuditCollector struct {
	Selection           *flowreport.AuditSelection                 `json:"-"`
	Records             []flowreport.ERA200AuditRecord             `json:"-"`
	Selectors           []flowreport.SelectorAuditRecord           `json:"-"`
	Suppressions        []model.SuppressionAuditRecord             `json:"-"`
	LineageSuppressions []flowreport.LineageSuppressionAuditRecord `json:"-"`
	ProofOutcomes       []flowreport.ProofOutcomeAuditRecord       `json:"-"`
	ProofOutcomeSummary []flowreport.ProofOutcomeAuditSummary      `json:"-"`
	pendingCuts         []pendingCut
	accounted           map[terminalReportOrigin]bool
	nextProofOutcomeID  uint64
	proofOutcomeKeys    map[string]uint64
	proofOutcomeCounts  [flowreport.ProofClaimKindCount]proofOutcomeCounts
	summaryEvidence     map[string]auditSummaryEvidence
	sourceDigests       map[string]string
	sourceRoot          string
	sourceEngine        string
	sourceScope         model.AuditScope
	sourceScopeReady    bool
}

func (c *Era200AuditCollector) RecordProofOutcome(
	at flowir.Location,
	claim proofClaim,
	submitted bool, status, stage, reason string,
	failure ...proofVerificationFailure,
) {
	if c == nil || c.Selection != nil && !c.Selection.ProofOutcomes && !c.Selection.ProofOutcomeSummary {
		return
	}
	if c.accounted != nil && claim.kind != flowreport.ProofCondition && claim.code != "ERA200" {
		c.accounted[terminalReportOrigin{at.File, at.Line, claim.code}] = true
		c.accounted[terminalReportOrigin{at.File, at.Line, ""}] = true
	}
	if c.Selection != nil && !c.Selection.ProofOutcomes {
		if claim.kind < flowreport.ProofClaimKindCount {
			counts := &c.proofOutcomeCounts[claim.kind]
			counts.records++
			if submitted {
				counts.submitted++
			} else {
				counts.preClaim++
			}
			switch {
			case status == flowreport.ProofOutcomeEmitted:
				counts.emitted++
			case submitted && status == flowreport.ProofOutcomeSuppressed:
				counts.verificationSuppressed++
			}
		}
		return
	}
	c.nextProofOutcomeID++
	dependencies := append([]string(nil), strings.Split(claim.value.Dependencies, "\x1f")...)
	if len(dependencies) == 1 && dependencies[0] == "" {
		dependencies = nil
	} else {
		sort.Strings(dependencies)
	}
	expression := claim.expressionSource
	if expression == "" {
		expression = claim.evaluationSource
	}
	scope, scopeErr := c.AuditScope()
	identity, err := scope.AuditIdentity(model.AuditIdentityFields{
		File: at.File, Line: at.Line, Column: at.Column,
		Kind: flowreport.ProofClaimMetricName(claim.kind), Code: claim.code, Expression: expression,
	})
	if scopeErr != nil || err != nil {
		// Audit records are fail-closed. Keep a deterministic invalid marker so
		// the checker reports the malformed source identity instead of accepting
		// a guessed path.
		identity = "invalid:" + at.File
	}
	if c.proofOutcomeKeys == nil {
		c.proofOutcomeKeys = map[string]uint64{}
	}
	c.proofOutcomeKeys[identity]++
	sourceSHA256 := c.SourceDigest(at.File)
	record := flowreport.ProofOutcomeAuditRecord{
		Engine:      c.sourceEngine,
		CandidateID: c.nextProofOutcomeID,
		Occurrence:  c.proofOutcomeKeys[identity], Identity: identity,
		Submitted: submitted,
		File:      at.File, Line: at.Line, Column: at.Column,
		Kind: flowreport.ProofClaimMetricName(claim.kind), Code: claim.code,
		Status: status, Stage: stage, Reason: reason,
		Expression: expression, Dependencies: dependencies,
		SourceSHA256: sourceSHA256,
	}
	if len(failure) != 0 {
		record.FailureNode = failure[0].node
		if failure[0].hasExpected {
			expected := failure[0].expected
			record.FailureExpected = &expected
		}
		if failure[0].hasActual {
			actual := failure[0].actual
			record.FailureActual = &actual
		}
	}
	c.ProofOutcomes = append(c.ProofOutcomes, record)
}

func (c *Era200AuditCollector) SourceDigest(file string) string {
	if c == nil {
		return ""
	}
	if digest := c.sourceDigests[file]; digest != "" {
		return digest
	}
	if path := c.CanonicalSourcePath(file); path != "" {
		return c.sourceDigests[path]
	}
	return ""
}

func (c *Era200AuditCollector) CanonicalSourcePath(path string) string {
	if path == "" {
		return ""
	}
	scope, err := c.AuditScope()
	if err != nil {
		return ""
	}
	rel, err := scope.CanonicalAuditPath(path)
	if err != nil {
		return ""
	}
	return filepath.Clean(filepath.Join(scope.Root(), filepath.FromSlash(rel)))
}

func (c *Era200AuditCollector) AuditScope() (model.AuditScope, error) {
	if c != nil && c.sourceScopeReady {
		return c.sourceScope, nil
	}
	if c == nil {
		return model.AuditScope{}, fmt.Errorf("nil audit collector")
	}
	scope, err := model.NewAuditScope(c.sourceRoot)
	if err == nil {
		c.sourceScope = scope
		c.sourceScopeReady = true
	}
	return scope, err
}

func (c *Era200AuditCollector) FinalizeProofOutcomes(metrics *flowreport.Metrics) {
	if c == nil || metrics == nil || c.Selection != nil && !c.Selection.ProofOutcomeSummary {
		return
	}
	for kind := range flowreport.ProofClaimKindCount {
		claims := metrics.ProofClaims[kind]
		preSuppressed := uint64(0)
		for _, count := range claims.PreSuppressed {
			preSuppressed += count
		}
		kindName := flowreport.ProofClaimMetricName(kind)
		counts := c.proofOutcomeCounts[kind]
		records, submittedRecords, preClaimRecords, emitted, verificationSuppressed := counts.records, counts.submitted, counts.preClaim, counts.emitted, counts.verificationSuppressed
		for _, outcome := range c.ProofOutcomes {
			if outcome.Kind != kindName {
				continue
			}
			records++
			if outcome.Submitted {
				submittedRecords++
			} else {
				preClaimRecords++
			}
			switch {
			case outcome.Status == flowreport.ProofOutcomeEmitted:
				emitted++
			case outcome.Submitted && outcome.Status == flowreport.ProofOutcomeSuppressed:
				verificationSuppressed++
			}
		}
		semanticReconciled := claims.SemanticReconciled()
		c.ProofOutcomeSummary = append(c.ProofOutcomeSummary, flowreport.ProofOutcomeAuditSummary{
			Kind: kindName, SemanticCandidates: claims.SemanticCandidates,
			SemanticSubmitted: claims.SemanticSubmitted, PreSuppressed: preSuppressed,
			Candidates: claims.Candidates, Emitted: claims.Emitted,
			VerificationSuppressed: claims.Suppressed[flowreport.ProofSuppressedVerification],
			AuditRecords:           records, SemanticReconciled: semanticReconciled,
			Reconciled: semanticReconciled && submittedRecords == claims.Candidates && preClaimRecords == preSuppressed && emitted == claims.Emitted && verificationSuppressed == claims.Suppressed[flowreport.ProofSuppressedVerification],
		})
	}
}

func (c *Era200AuditCollector) RecordPreClaimSuppression(
	at flowir.Location, kind flowreport.ProofClaimKind, reason string, expression, dependencies string,
) {
	if c == nil || c.Selection != nil && !c.Selection.ProofOutcomes && !c.Selection.ProofOutcomeSummary {
		return
	}
	value := proofClaim{kind: kind, expressionSource: expression, value: flowvalue.Value{Dependencies: dependencies}}
	stage := flowreport.ProofOutcomeStageLineage
	if reason == "duplicate" {
		stage = flowreport.ProofOutcomeStageDedupe
	}
	c.RecordProofOutcome(at, value, false, flowreport.ProofOutcomeSuppressed, stage, reason)
}

type lineageSuppressionContext struct {
	at           flowir.Location
	function     string
	kind         flowreport.ProofClaimKind
	reason       flowreport.ProofLineageSuppressionReason
	expression   string
	dependencies string
	failure      *runtimeFactLineageFailure
	nodes        []flowcfg.Node
}

func (c *Era200AuditCollector) SuppressLineage(context lineageSuppressionContext) {
	if c == nil {
		return
	}
	if c.Selection != nil && !c.Selection.LineageSuppressions {
		c.RecordPreClaimSuppression(context.at, context.kind, flowreport.ProofLineageSuppressionReasonName(context.reason), context.expression, context.dependencies)
		return
	}
	values := []string{}
	if context.dependencies != "" {
		values = strings.Split(context.dependencies, "\x1f")
		sort.Strings(values)
	}
	record := flowreport.LineageSuppressionAuditRecord{
		File: context.at.File, Function: context.function, Line: context.at.Line, Column: context.at.Column,
		Kind: flowreport.ProofClaimMetricName(context.kind), Reason: flowreport.ProofLineageSuppressionReasonName(context.reason),
		Expression: context.expression, Dependencies: values, SourceSHA256: c.sourceDigests[context.at.File],
	}
	if context.failure != nil {
		result := context.failure.result
		record.Fact = context.failure.fact
		record.FailureKind = pklineage.RuntimeFactLineageFailureName(result.Failure.Kind)
		record.FailureCommand, record.FailureTarget, record.FailureEffect =
			result.Failure.Command, result.Failure.Target, result.Failure.Effect
		record.Expected, record.Actual = result.Failure.Expected, result.Failure.Actual
		record.TraceNodes, record.TraceEdges = len(result.Trace.Nodes), len(result.Trace.Parents)
		record.FrontierNodes = len(result.Failure.Frontier)
		if result.Trace.Fact != "" {
			record.TraceSHA256 = auditLineageTraceDigest(result.Trace)
		}
		index := result.Failure.CFGNode
		if index >= 0 && index < len(context.nodes) {
			at := context.nodes[index].Location()
			record.FailureFile, record.FailureLine, record.FailureColumn = at.File, at.Line, at.Column
			record.FailureSourceSHA256 = c.sourceDigests[at.File]
		}
	}
	c.LineageSuppressions = append(c.LineageSuppressions, record)
	c.RecordPreClaimSuppression(context.at, context.kind, record.Reason, context.expression, strings.Join(values, "\x1f"))
}

type auditSummaryEvidence struct {
	identity string
	digest   string
}

func (c *Era200AuditCollector) SetSourceEvidence(root string, sources []model.SourceFile, engine string) {
	if c == nil {
		return
	}
	c.sourceDigests = make(map[string]string, len(sources))
	c.sourceEngine = engine
	if scope, err := model.NewAuditScope(root); err == nil {
		c.sourceScope = scope
		c.sourceScopeReady = true
		c.sourceRoot = scope.Root()
	} else {
		c.sourceRoot = root
		c.sourceScope = model.AuditScope{}
		c.sourceScopeReady = false
	}
	for _, source := range sources {
		digest := sha256.Sum256([]byte(source.Text))
		hexdigest := fmt.Sprintf("%x", digest)
		c.sourceDigests[source.Path] = hexdigest
		if path := c.CanonicalSourcePath(source.Path); path != "" {
			c.sourceDigests[path] = hexdigest
		}
	}
}

func (c *Era200AuditCollector) SuppressCaseOverlap(at flowir.Location, previous flowir.Location, shape string) {
	if c == nil || c.Selection != nil && !c.Selection.Suppressions || at.File == "" || previous.Line <= 0 {
		return
	}
	c.Suppressions = append(c.Suppressions, model.SuppressionAuditRecord{
		File: at.File, Line: at.Line, Column: at.Column, Code: "ERA133",
		Reason: "empty-case-predecessor", ContextLine: previous.Line, Shape: shape,
		SourceIdentity: at.File, SourceSHA256: c.sourceDigests[at.File],
	})
}

func (c *Era200AuditCollector) SetSummaryEvidence(bodies map[string]flowir.Body) {
	if c == nil || c.Selection != nil && !c.Selection.ERA200 {
		return
	}
	c.summaryEvidence = make(map[string]auditSummaryEvidence, len(bodies))
	for name, body := range bodies {
		var source strings.Builder
		for _, line := range body.Statements(body.Source) {
			source.WriteString(line.Statement().Text)
			source.WriteByte('\n')
		}
		digest := sha256.Sum256([]byte(source.String()))
		c.summaryEvidence[name] = auditSummaryEvidence{
			identity: fmt.Sprintf("%s:%d", body.Source.Path, body.At.Line),
			digest:   fmt.Sprintf("%x", digest),
		}
	}
}

type era200ConditionContext struct {
	nodes         []flowcfg.Node
	states        flowcfg.States
	index         int
	value         flowvalue.Value
	effects       map[string]flowcall.Summary
	invocations   map[flowir.Location][]flowcall.SummaryInvocation
	runtimeProof  *flowcertificate.SourceAuthorities
	initial       flowvalue.Env
	lineageTraces map[string]pklineage.RuntimeFactLineageTrace
}

func (c *Era200AuditCollector) Condition(
	at flowir.Location,
	truth bool,
	context era200ConditionContext,
) {
	if c == nil || c.Selection != nil && !c.Selection.ERA200 {
		return
	}
	dependencies := strings.Split(context.value.Dependencies, "\x1f")
	sort.Strings(dependencies)
	expression := flowcfg.CfgNodeIR(context.nodes[context.index]).CachedExpression().Source()
	origins := auditConditionOrigins(context)
	result := "false"
	if truth {
		result = "true"
	}
	record := flowreport.ERA200AuditRecord{
		File: at.File, Function: auditFunctionName(context.nodes, context.index), Line: at.Line, Column: at.Column,
		Variant: flowreport.ERA200AuditCondition, Result: result, Cause: auditConditionCause(origins),
		Expression: expression, Dependencies: dependencies, Origins: origins,
	}
	summaryFact := ""
	if record.Cause == string(flowreport.ERA200OriginSummary) && len(origins) == 1 && strings.HasPrefix(origins[0].Fact, flowvalue.FunctionDependencyPrefix) {
		summaryFact = origins[0].Fact
	} else {
		for _, origin := range origins {
			if strings.HasPrefix(origin.Fact, flowvalue.FunctionDependencyPrefix) {
				summaryFact = ""
				break
			}
			if !strings.HasPrefix(origin.Fact, flowvalue.BranchFunctionDependencyPrefix) {
				continue
			}
			if summaryFact != "" && summaryFact != origin.Fact {
				summaryFact = ""
				break
			}
			summaryFact = origin.Fact
		}
	}
	if summaryFact != "" {
		prefix := flowvalue.FunctionDependencyPrefix
		if strings.HasPrefix(summaryFact, flowvalue.BranchFunctionDependencyPrefix) {
			prefix = flowvalue.BranchFunctionDependencyPrefix
		}
		record.Target = flowir.Key(strings.TrimPrefix(summaryFact, prefix))
		if evidence, ok := c.summaryEvidence[record.Target]; ok {
			record.Definition = evidence.identity
			record.DefinitionSHA256 = evidence.digest
		}
	}
	c.Records = append(c.Records, record)
}

func (c *Era200AuditCollector) Region(
	first, last flowir.Location,
	message string,
	region unreachableRegion,
	analysis cfgAnalysis,
	witness pkclaims.UnreachableWitness,
) {
	if c == nil || c.Selection != nil && !c.Selection.ERA200 {
		return
	}
	cause := auditWitnessRegionCause(witness.Causes)
	origins := make([]flowreport.ERA200AuditOrigin, 0, len(witness.Causes))
	for _, witnessCause := range witness.Causes {
		if witnessCause.Source < 0 || witnessCause.Source >= len(analysis.nodes) {
			continue
		}
		at := analysis.nodes[witnessCause.Source].Location()
		regionCause := auditRegionCause(witnessCause.Kind)
		origins = append(origins, flowreport.ERA200AuditOrigin{
			Cause: auditRegionOriginCause(regionCause),
			File:  at.File, Line: at.Line, Column: at.Column,
		})
	}
	if len(origins) == 0 {
		origins = append(origins, flowreport.ERA200AuditOrigin{
			Cause: flowreport.ERA200OriginUnknown, File: first.File, Line: first.Line, Column: first.Column,
		})
	}
	c.Records = append(c.Records, flowreport.ERA200AuditRecord{
		File: first.File, Function: auditFunctionName(analysis.nodes, region.indexes[0]), Line: first.Line, Column: first.Column,
		Variant: flowreport.ERA200AuditRegion, Result: "unreachable", Cause: string(cause),
		Dependencies: []string{}, Origins: origins,
		RegionStatements: len(region.indexes), RegionFirstLine: first.Line, RegionLastLine: last.Line,
	})
}

func auditWitnessRegionCause(causes []pkclaims.UnreachableCause) flowreport.ERA200RegionCause {
	if len(causes) == 0 {
		return flowreport.ERA200CauseStructural
	}
	kinds := map[flowreport.ERA200RegionCause]bool{}
	for _, cause := range causes {
		kinds[auditRegionCause(cause.Kind)] = true
	}
	if len(kinds) != 1 {
		return flowreport.ERA200CauseMultiple
	}
	for cause := range kinds {
		return cause
	}
	return flowreport.ERA200CauseStructural
}

func auditRegionCause(kind pkclaims.UnreachableCauseKind) flowreport.ERA200RegionCause {
	switch kind {
	case pkclaims.UnreachableCauseExplicitTransfer:
		return flowreport.ERA200CauseExplicitTransfer
	case pkclaims.UnreachableCauseBranch:
		return flowreport.ERA200CauseBranch
	case pkclaims.UnreachableCauseNonReturning:
		return flowreport.ERA200CauseNonReturning
	case pkclaims.UnreachableCauseOptionalFallback:
		return flowreport.ERA200CauseOptionalFallback
	case pkclaims.UnreachableCauseEmptyCase:
		return flowreport.ERA200CauseEmptyCase
	default:
		return flowreport.ERA200CauseStructural
	}
}

func auditFunctionName(nodes []flowcfg.Node, index int) string {
	for i := min(index, len(nodes)-1); i >= 0; i-- {
		if nodes[i].Kind() == model.StatementFunction {
			return nodes[i].Name()
		}
	}
	return ""
}

func auditConditionCause(origins []flowreport.ERA200AuditOrigin) string {
	if len(origins) == 1 {
		return string(origins[0].Cause)
	}
	if len(origins) > 1 {
		return string(flowreport.ERA200OriginJoin)
	}
	return string(flowreport.ERA200OriginUnknown)
}

func auditRegionOriginCause(cause flowreport.ERA200RegionCause) flowreport.ERA200OriginKind {
	switch cause {
	case flowreport.ERA200CauseExplicitTransfer:
		return flowreport.ERA200OriginExplicit
	case flowreport.ERA200CauseBranch:
		return flowreport.ERA200OriginBranch
	case flowreport.ERA200CauseNonReturning:
		return flowreport.ERA200OriginNonReturn
	case flowreport.ERA200CauseOptionalFallback:
		return flowreport.ERA200OriginFallback
	case flowreport.ERA200CauseEmptyCase:
		return flowreport.ERA200OriginEmptyCase
	case flowreport.ERA200CauseStructural:
		return flowreport.ERA200OriginStructural
	case flowreport.ERA200CauseUnknown:
		return flowreport.ERA200OriginUnknown
	default:
		return flowreport.ERA200OriginBuiltin
	}
}

func auditConditionOrigins(
	context era200ConditionContext,
) []flowreport.ERA200AuditOrigin {
	pending, _, valid := conditionDependencies(context.value.Dependencies)
	if !valid {
		pending, valid = incomingConditionDependencies(context.value.Dependencies)
		if !valid {
			return []flowreport.ERA200AuditOrigin{{Cause: flowreport.ERA200OriginUnknown}}
		}
	}
	origins := make([]flowreport.ERA200AuditOrigin, 0, len(pending)+1)
	for _, dependency := range strings.Split(context.value.Dependencies, "\x1f") {
		switch {
		case strings.HasPrefix(dependency, flowvalue.FunctionDependencyPrefix), strings.HasPrefix(dependency, flowvalue.BranchFunctionDependencyPrefix):
			origins = append(origins, auditOrigin(dependency, flowreport.ERA200OriginSummary, context.nodes[context.index].Location()))
		case strings.HasPrefix(dependency, "$STATE:"):
			origins = append(origins, flowreport.ERA200AuditOrigin{Fact: dependency, Cause: flowreport.ERA200OriginUnknown})
		}
	}
	auditJoinedOrigins(context, pending, &origins)
	auditBackwardOrigins(context, pending, &origins)
	for fact := range pending {
		origins = append(origins, flowreport.ERA200AuditOrigin{Fact: fact, Cause: flowreport.ERA200OriginUnknown})
	}
	sort.Slice(origins, func(i, j int) bool {
		if origins[i].Fact != origins[j].Fact {
			return origins[i].Fact < origins[j].Fact
		}
		if origins[i].Line != origins[j].Line {
			return origins[i].Line < origins[j].Line
		}
		return origins[i].Cause < origins[j].Cause
	})
	return origins
}

func auditJoinedOrigins(
	context era200ConditionContext,
	pending map[string]bool,
	origins *[]flowreport.ERA200AuditOrigin,
) {
	for fact := range pending {
		trace, ok := context.lineageTraces[fact]
		if !ok || trace.Fact != fact {
			continue
		}
		*origins = append(*origins, auditTraceOrigins(trace, context.nodes)...)
		delete(pending, fact)
	}
}

func auditTraceOrigins(trace pklineage.RuntimeFactLineageTrace, nodes []flowcfg.Node) []flowreport.ERA200AuditOrigin {
	seen, origins := map[pklineage.RuntimeFactTraceID]bool{}, []flowreport.ERA200AuditOrigin{}
	originNodes := map[int]flowreport.ERA200OriginKind{}
	var visit func(pklineage.RuntimeFactTraceID)
	visit = func(id pklineage.RuntimeFactTraceID) {
		if id == 0 || seen[id] {
			return
		}
		seen[id] = true
		node, ok := trace.Node(id)
		if !ok || node.CFGNode < 0 || node.CFGNode >= len(nodes) {
			return
		}
		if kind, terminal := auditTraceOriginKind(node.Kind); terminal {
			originNodes[node.CFGNode] = kind
			return
		}
		for _, parent := range trace.ParentIDs(node) {
			visit(parent)
		}
	}
	visit(trace.Root)
	indexes := make([]int, 0, len(originNodes))
	for index := range originNodes {
		indexes = append(indexes, index)
	}
	sort.Ints(indexes)
	digest := auditLineageTraceDigest(trace)
	for _, index := range indexes {
		origin := auditOrigin(trace.Fact, originNodes[index], nodes[index].Location())
		origin.TraceSHA256, origin.TraceNodes, origin.TraceEdges = digest, len(trace.Nodes), len(trace.Parents)
		origins = append(origins, origin)
	}
	return origins
}

func auditLineageTraceDigest(trace pklineage.RuntimeFactLineageTrace) string {
	payload := fmt.Sprintf("%q|%#v|%d|%#v|%#v", trace.Fact, trace.Value, trace.Root, trace.Nodes, trace.Parents)
	if len(trace.RefinedEdges) != 0 {
		payload += fmt.Sprintf("|refined:%#v", trace.RefinedEdges)
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(payload)))
}

func auditTraceOriginKind(kind pklineage.RuntimeFactTraceKind) (flowreport.ERA200OriginKind, bool) {
	switch kind {
	case pklineage.RuntimeFactTraceForRange:
		return flowreport.ERA200OriginBuiltin, true
	case pklineage.RuntimeFactTraceAssignment, pklineage.RuntimeFactTraceCompound,
		pklineage.RuntimeFactTraceNamedMutation:
		return flowreport.ERA200OriginAssignment, true
	case pklineage.RuntimeFactTraceIncrement:
		return flowreport.ERA200OriginIncrement, true
	case pklineage.RuntimeFactTraceCallPost:
		return flowreport.ERA200OriginSummary, true
	default:
		return "", false
	}
}

func auditBackwardOrigins(context era200ConditionContext, pending map[string]bool, origins *[]flowreport.ERA200AuditOrigin) {
	for i := context.index - 1; i >= 0 && len(pending) > 0; i-- {
		state, reached := context.states.Reader(i)
		if !reached {
			state = floweval.MapStateView{}
		}
		auditIncrementOrigin(origins, pending, context.nodes[i], state)
		before := cloneAuditPending(pending)
		clearConditionDependencies(pending, context.nodes[i], state)
		auditClearedOrigins(origins, before, pending, context.nodes[i], flowreport.ERA200OriginAssignment)
		before = cloneAuditPending(pending)
		clearCertifiedCallPostDependencies(pending, context.nodes[i], context.effects, context.invocations)
		auditClearedOrigins(origins, before, pending, context.nodes[i], flowreport.ERA200OriginSummary)
		if abstractProofBoundary(context.nodes[i].Statement()) && !summarizedProofBoundary(context.nodes[i], context.effects, context.invocations) {
			return
		}
	}
}

func cloneAuditPending(source map[string]bool) map[string]bool {
	out := make(map[string]bool, len(source))
	for name := range source {
		out[name] = true
	}
	return out
}

func auditClearedOrigins(out *[]flowreport.ERA200AuditOrigin, before, after map[string]bool, node flowcfg.Node, fallback flowreport.ERA200OriginKind) {
	kind := auditNodeOriginKind(node, fallback)
	for fact := range before {
		if !after[fact] {
			*out = append(*out, auditOrigin(fact, kind, node.Location()))
		}
	}
}

func auditNodeOriginKind(node flowcfg.Node, fallback flowreport.ERA200OriginKind) flowreport.ERA200OriginKind {
	if _, ok := flowcfg.CfgNodeIR(node).CachedAssignment(); ok {
		return flowreport.ERA200OriginAssignment
	}
	if _, delta := flowcfg.CfgNodeIR(node).CachedIncrement(); delta != 0 {
		return flowreport.ERA200OriginIncrement
	}
	if flowir.IsStaticCall(node.Command()) || flowir.IsFormCall(node.Command()) {
		return flowreport.ERA200OriginSummary
	}
	if fallback == flowreport.ERA200OriginAssignment {
		return flowreport.ERA200OriginBuiltin
	}
	return fallback
}

func auditIncrementOrigin(out *[]flowreport.ERA200AuditOrigin, pending map[string]bool, node flowcfg.Node, state flowstate.Reader) {
	target, delta := flowcfg.CfgNodeIR(node).CachedIncrement()
	if delta == 0 || !target.Parsed {
		return
	}
	compact, ok := target.Node()
	if !ok {
		return
	}
	name := ""
	switch compact.Kind {
	case model.ExprName:
		name = flowir.Key(target.Arena.SymbolValue(compact.Symbol()))
	case model.ExprArray:
		name, _ = floweval.AbstractArrayKeyReaderID(target.Arena, compact, state)
	}
	if pending[name] {
		*out = append(*out, auditOrigin(name, flowreport.ERA200OriginIncrement, node.Location()))
	}
}

func auditOrigin(fact string, kind flowreport.ERA200OriginKind, at flowir.Location) flowreport.ERA200AuditOrigin {
	return flowreport.ERA200AuditOrigin{Fact: fact, Cause: kind, File: at.File, Line: at.Line, Column: at.Column}
}

package proof

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	expr "github.com/prepaser/eracheck/internal/proofkernel/expr"

	gate2 "github.com/prepaser/eracheck/internal/proofkernel/summary/gate"

	model "github.com/prepaser/eracheck/internal/model"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	"fmt"
	"sort"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

type unreachableRegion struct {
	indexes []int
}

type literalDisabledCandidate struct {
	condition, start, end int
}

type constDisabledCandidate struct {
	condition, start, end int
	evidence              []proofsource.ConstDeclarationEvidence
}

type gateDisabledCandidate struct {
	condition, start, end int
	target                string
}

type parameterizedGateDisabledCandidate struct {
	condition, start, end int
	target                string
}

type parameterizedGateConditionCandidate struct {
	condition int
	target    string
}

type gateDisabledVerification struct {
	conditions        []int
	gate              gate2.LiteralReturnGate
	parameterizedGate gate2.ParameterizedReturnGate
	nested            graph.ParameterizedNestedRegion
	isNested          bool
	verifier          *pksummary.GateDisabledVerifier
}

type nestedParameterizedGateVerification struct {
	region       unreachableRegion
	verification gateDisabledVerification
}

type parameterizedGateConditionVerification struct {
	condition int
	gate      gate2.ParameterizedReturnGate
	parent    graph.GateDisabledRegion
	nested    bool
	verifier  *pksummary.GateDisabledVerifier
}

type parameterizedGateReports struct {
	regions    []unreachableRegion
	verified   []gateDisabledVerification
	nested     []nestedParameterizedGateVerification
	conditions []parameterizedGateConditionVerification
	suppressed map[int]bool
}

type parameterizedGatePreflight struct {
	outer            []parameterizedGateDisabledCandidate
	direct           []parameterizedGateConditionCandidate
	nestedRegions    []parameterizedGateDisabledCandidate
	nestedConditions []parameterizedGateConditionCandidate
}

func (p parameterizedGatePreflight) HasCandidates() bool {
	return len(p.outer) > 0 || len(p.direct) > 0
}

type unreachableRegionVerification struct {
	kernelProof graph.CFGCertificate
	reachable   []bool
	gates       []gateDisabledVerification
}

type regionLocations struct{ first, last flowir.Location }

func collectUnreachableRegions(nodes []flowcfg.Node, reachable []bool) []unreachableRegion {
	var regions []unreachableRegion
	var current []int
	flush := func() {
		if len(current) > 0 {
			regions = append(regions, unreachableRegion{indexes: current})
			current = nil
		}
	}
	for index, node := range nodes {
		if index < len(reachable) && reachable[index] {
			if reportableCFGNode(node) {
				flush()
			}
			continue
		}
		if !unreachableReportable(nodes, reachable, index) {
			continue
		}
		current = append(current, index)
	}
	flush()
	return regions
}

func unreachableReportable(nodes []flowcfg.Node, reachable []bool, index int) bool {
	if !reportableCFGNode(nodes[index]) {
		return false
	}
	if !sifUnreachable(nodes, index) || index == 0 || index-1 >= len(reachable) || !reachable[index-1] {
		return true
	}
	value, literal := literalCFGCondition(nodes[index-1])
	if literal && value == 0 {
		return true
	}
	value, _, config := configCFGCondition(nodes[index-1])
	return config && value == 0
}

func reportableCFGNode(node flowcfg.Node) bool {
	return node.Kind() != model.StatementLabel && node.Command() != "" && !isJoin(node.Command()) && !IsDirective(node.Command())
}

func literalCFGCondition(node flowcfg.Node) (int, bool) {
	if !node.ConstKnown || !node.Expression.Parsed {
		return 0, false
	}
	return LiteralOperandCondition(node.Expression, node.Operands())
}

func LiteralOperandCondition(operand flowir.OperandIR, source string) (int, bool) {
	if !operand.Parsed {
		return 0, false
	}
	certificate := kernelCFGCondition(operand, true, nil, floweval.MapStateView{})
	return expr.VerifyLiteralCondition(source, certificate)
}

func configCFGCondition(node flowcfg.Node) (int, []proofsource.ConstDeclarationEvidence, bool) {
	if !node.ConstKnown || node.ConfigProof == nil || len(node.ConfigProof.Evidence) == 0 {
		return 0, nil, false
	}
	return node.Constant, node.ConfigProof.Evidence, true
}

func collectLiteralDisabledCandidates(nodes []flowcfg.Node, reachable []bool) []literalDisabledCandidate {
	var candidates []literalDisabledCandidate
	for condition := range nodes {
		start, end, ok := reachableLiteralDisabledBounds(nodes, reachable, condition)
		if ok {
			candidates = append(candidates, literalDisabledCandidate{condition: condition, start: start, end: end})
		}
	}
	return candidates
}

func collectConstDisabledCandidates(nodes []flowcfg.Node, reachable []bool) []constDisabledCandidate {
	var candidates []constDisabledCandidate
	for condition, node := range nodes {
		if condition >= len(reachable) || !reachable[condition] {
			continue
		}
		value, evidence, ok := configCFGCondition(node)
		if !ok {
			continue
		}
		start, end, ok := literalDisabledNodeBounds(nodes, condition, value)
		if ok {
			candidates = append(candidates, constDisabledCandidate{
				condition: condition, start: start, end: end, evidence: evidence,
			})
		}
	}
	return candidates
}

func collectGateDisabledCandidates(nodes []flowcfg.Node, reachable []bool, gates map[string]gate2.LiteralReturnGate) []gateDisabledCandidate {
	var candidates []gateDisabledCandidate
	for condition, node := range nodes {
		if condition >= len(reachable) || !reachable[condition] {
			continue
		}
		value, target, ok := gateCFGCondition(node, gates)
		if !ok {
			continue
		}
		start, end, ok := literalDisabledNodeBounds(nodes, condition, value)
		if ok {
			candidates = append(candidates, gateDisabledCandidate{
				condition: condition, start: start, end: end, target: target,
			})
		}
	}
	return candidates
}

func collectParameterizedGatePreflight(nodes []flowcfg.Node, reachable []bool, gates map[string]gate2.ParameterizedReturnGate) parameterizedGatePreflight {
	var preflight parameterizedGatePreflight
	if len(gates) == 0 {
		return preflight
	}
	for condition, node := range nodes {
		target, ok := parameterizedGateCFGCondition(node, gates)
		if !ok {
			continue
		}
		start, end, ok := literalDisabledNodeSpan(nodes, condition, 0)
		if !ok {
			continue
		}
		preflight.Add(nodes, condition, start, end, target, condition < len(reachable) && reachable[condition])
	}
	return preflight
}

func (p *parameterizedGatePreflight) Add(nodes []flowcfg.Node, condition, start, end int, target string, reachable bool) {
	if start < end {
		candidate := parameterizedGateDisabledCandidate{condition: condition, start: start, end: end, target: target}
		p.nestedRegions = append(p.nestedRegions, candidate)
		if reachable {
			p.outer = append(p.outer, candidate)
		}
	}
	if _, reportable := reportableSyntacticBody(nodes, start, end); !reportable {
		candidate := parameterizedGateConditionCandidate{condition: condition, target: target}
		p.nestedConditions = append(p.nestedConditions, candidate)
		if reachable {
			p.direct = append(p.direct, candidate)
		}
	}
}

func bindParameterizedGateCertificates(analysis cfgAnalysis, certificate *graph.CFGCertificate, gates map[string]gate2.ParameterizedReturnGate) bool {
	if certificate == nil {
		return false
	}
	changed := false
	for index, node := range analysis.nodes {
		if index >= len(certificate.Nodes) {
			continue
		}
		target, ok := parameterizedGateCFGCondition(node, gates)
		if !ok {
			continue
		}
		expression := flowcfg.CfgNodeIR(node).CachedExpression()
		if certificate.Nodes[index].Condition.Root != 0 {
			if pksummary.CertifyParameterizedCondition(certificate, index, gates[target]) {
				changed = true
				continue
			}
		}
		// Bypass only the abstract-value allocation gate; the kernel still authenticates the expression.
		condition := kernelCFGCondition(expression, true, node.ProofFacts, kernelCFGState(analysis.states, index))
		previous := certificate.Nodes[index].Condition
		certificate.Nodes[index].Condition = condition
		if pksummary.CertifyParameterizedCondition(certificate, index, gates[target]) {
			changed = true
		} else {
			certificate.Nodes[index].Condition = previous
		}
	}
	return changed
}

func collectParameterizedGateReports(nodes []flowcfg.Node, proofReachable []bool, kernelProof graph.CFGCertificate, gates map[string]gate2.ParameterizedReturnGate, preflight parameterizedGatePreflight) parameterizedGateReports {
	reports := parameterizedGateReports{suppressed: map[int]bool{}}
	if !preflight.HasCandidates() {
		return reports
	}
	reports.regions = collectUnreachableRegions(nodes, proofReachable)
	reports.verified, reports.suppressed = verifyParameterizedGateDisabledRegions(kernelProof, gates, preflight.outer, reports.regions)
	conditions, suppressed := verifyParameterizedGateConditions(kernelProof, gates, preflight.direct)
	reports.conditions = conditions
	for condition := range suppressed {
		reports.suppressed[condition] = true
	}
	nested, nestedSuppressed := verifyNestedParameterizedGateRegions(nodes, preflight.nestedRegions, reports.regions, reports.verified)
	reports.nested = nested
	for condition := range nestedSuppressed {
		reports.suppressed[condition] = true
	}
	nestedConditionReports, nestedConditionSuppressed := verifyNestedParameterizedGateConditions(preflight.nestedConditions, reports.regions, reports.verified)
	reports.conditions = append(reports.conditions, nestedConditionReports...)
	for condition := range nestedConditionSuppressed {
		reports.suppressed[condition] = true
	}
	return reports
}

func certifiedLiteralGates(nodes []flowcfg.Node, effects map[string]flowcall.Summary) map[string]gate2.LiteralReturnGate {
	var gates map[string]gate2.LiteralReturnGate
	for _, node := range nodes {
		expression := flowcfg.CfgNodeIR(node).CachedExpression()
		if !abstractConditionCommand(node.Command()) || !expression.Parsed {
			continue
		}
		for _, name := range floweval.AbstractExpressionCallsID(expression.Arena, expression.Expression, nil) {
			summary, ok := effects[name]
			value, isLiteral := summary.LiteralGate.Value()
			if !ok || summary.Certified&flowcall.SummaryCertifiedLiteralGate == 0 || !isLiteral || value < 0 || value > 1 {
				continue
			}
			if gates == nil {
				gates = map[string]gate2.LiteralReturnGate{}
			}
			gates[name] = summary.LiteralGate
		}
	}
	return gates
}

func CertifiedParameterizedGateCatalog(effects map[string]flowcall.Summary) map[string]gate2.ParameterizedReturnGate {
	var gates map[string]gate2.ParameterizedReturnGate
	for name, summary := range effects {
		value, ok := summary.ParameterizedGate.EvaluateLiteralZero()
		if summary.Certified&flowcall.SummaryCertifiedParameterizedGate != 0 && ok && value == 0 {
			if gates == nil {
				gates = map[string]gate2.ParameterizedReturnGate{}
			}
			gates[name] = summary.ParameterizedGate
		}
	}
	return gates
}

func certifiedParameterizedGates(nodes []flowcfg.Node, catalog map[string]gate2.ParameterizedReturnGate) map[string]gate2.ParameterizedReturnGate {
	if len(catalog) == 0 {
		return nil
	}
	gates := map[string]gate2.ParameterizedReturnGate{}
	for _, node := range nodes {
		expression := flowcfg.CfgNodeIR(node).CachedExpression()
		if !abstractConditionCommand(node.Command()) || !expression.Parsed {
			continue
		}
		for _, name := range floweval.AbstractExpressionCallsID(expression.Arena, expression.Expression, nil) {
			if gate, ok := catalog[name]; ok {
				gates[name] = gate
			}
		}
	}
	return gates
}

func gateCFGCondition(node flowcfg.Node, gates map[string]gate2.LiteralReturnGate) (int, string, bool) {
	expression := flowcfg.CfgNodeIR(node).CachedExpression()
	if node.ConstKnown || !expression.Parsed || len(gates) == 0 {
		return 0, "", false
	}
	arena, id := expression.Arena, expression.Expression
	target, ok := singleLiteralGateExpression(arena, id, gates)
	if !ok {
		return 0, "", false
	}
	evaluate := func(value int) (int, bool) {
		result := floweval.EvalAbstractID(arena, id, flowvalue.Env{"$FUNC:" + target: flowvalue.Constant(value)})
		if !result.IsConstant() {
			return 0, false
		}
		return result.Min, true
	}
	zero, zeroKnown := evaluate(0)
	one, oneKnown := evaluate(1)
	if !zeroKnown || !oneKnown || (zero != 0) == (one != 0) {
		return 0, "", false
	}
	value := zero
	gateValue, _ := gates[target].Value()
	if gateValue == 1 {
		value = one
	}
	return value, target, true
}

func parameterizedGateCFGCondition(node flowcfg.Node, gates map[string]gate2.ParameterizedReturnGate) (string, bool) {
	expression := flowcfg.CfgNodeIR(node).CachedExpression()
	if !expression.Parsed || len(gates) == 0 {
		return "", false
	}
	return leftmostParameterizedGateCall(expression.Arena, expression.Expression, gates)
}

func leftmostParameterizedGateCall(arena *flowir.Arena, id model.ExprID, gates map[string]gate2.ParameterizedReturnGate) (string, bool) {
	if arena == nil || !arena.Contains(id) {
		return "", false
	}
	node := arena.NodeAt(id)
	if node.Kind == model.ExprBinary && arena.SymbolValue(node.Symbol()) == "&&" {
		return leftmostParameterizedGateCall(arena, node.Left, gates)
	}
	if node.Kind != model.ExprCall || node.Count != 1 {
		return "", false
	}
	name := flowir.Key(arena.SymbolValue(node.Symbol()))
	gate, ok := gates[name]
	if !ok {
		return "", false
	}
	actual := arena.ArgumentAt(int(node.Left))
	if !arena.Contains(actual) {
		return "", false
	}
	literal := arena.NodeAt(actual)
	if literal.Kind != model.ExprInteger || literal.Integer() != 0 {
		return "", false
	}
	value, certified := gate.EvaluateLiteralZero()
	return name, certified && value == 0
}

func singleLiteralGateExpression(arena *flowir.Arena, id model.ExprID, gates map[string]gate2.LiteralReturnGate) (string, bool) {
	target := ""
	var visit func(model.ExprID) bool
	visit = func(id model.ExprID) bool {
		if arena == nil || !arena.Contains(id) {
			return false
		}
		node := arena.NodeAt(id)
		switch node.Kind {
		case model.ExprInteger:
			return true
		case model.ExprUnary:
			return visit(node.Left)
		case model.ExprBinary:
			return visit(node.Left) && visit(node.Right)
		case model.ExprCall:
			name := flowir.Key(arena.SymbolValue(node.Symbol()))
			if node.Count != 0 || target != "" {
				return false
			}
			if _, ok := gates[name]; !ok {
				return false
			}
			target = name
			return true
		default:
			return false
		}
	}
	valid := visit(id)
	return target, valid && target != ""
}

func literalDisabledConditions(candidates []literalDisabledCandidate, region unreachableRegion) []int {
	covered := make(map[int]bool, len(region.indexes))
	var conditions []int
	for _, candidate := range candidates {
		if coverUnreachableRegion(region, covered, candidate.start, candidate.end) {
			conditions = append(conditions, candidate.condition)
		}
	}
	if len(covered) != len(region.indexes) {
		return nil
	}
	return conditions
}

func constDisabledConditions(candidates []constDisabledCandidate, region unreachableRegion) ([]int, []proofsource.ConstDeclarationEvidence) {
	covered := make(map[int]bool, len(region.indexes))
	declarations := map[string]proofsource.ConstDeclarationEvidence{}
	var conditions []int
	for _, candidate := range candidates {
		if !coverUnreachableRegion(region, covered, candidate.start, candidate.end) {
			continue
		}
		conditions = append(conditions, candidate.condition)
		for _, evidence := range candidate.evidence {
			declarations[evidence.Name] = evidence
		}
	}
	if len(covered) != len(region.indexes) {
		return nil, nil
	}
	evidence := make([]proofsource.ConstDeclarationEvidence, 0, len(declarations))
	for _, declaration := range declarations {
		evidence = append(evidence, declaration)
	}
	sort.Slice(evidence, func(i, j int) bool { return evidence[i].Name < evidence[j].Name })
	return conditions, evidence
}

func gateDisabledConditions(candidates []gateDisabledCandidate, region unreachableRegion) ([]int, string) {
	covered := make(map[int]bool, len(region.indexes))
	var conditions []int
	target := ""
	for _, candidate := range candidates {
		if target != "" && candidate.target != target {
			continue
		}
		if !coverUnreachableRegion(region, covered, candidate.start, candidate.end) {
			continue
		}
		target = candidate.target
		conditions = append(conditions, candidate.condition)
	}
	if len(covered) != len(region.indexes) {
		return nil, ""
	}
	return conditions, target
}

func verifyGateDisabledRegions(kernelProof graph.CFGCertificate, gates map[string]gate2.LiteralReturnGate, candidates []gateDisabledCandidate, regions []unreachableRegion) ([]gateDisabledVerification, map[int]bool) {
	verified := make([]gateDisabledVerification, len(regions))
	suppressed := map[int]bool{}
	if len(gates) == 0 {
		return verified, suppressed
	}
	if len(candidates) == 0 {
		return verified, suppressed
	}
	verifier := pksummary.CompileGateDisabledVerifier(kernelProof)
	for i, region := range regions {
		conditions, target := gateDisabledConditions(candidates, region)
		witness := graph.GateDisabledRegion{Conditions: conditions, Nodes: region.indexes}
		gate, ok := gates[target]
		if len(conditions) == 0 || !ok || !verifier.Certifies(gate, witness) {
			continue
		}
		verified[i] = gateDisabledVerification{conditions: conditions, gate: gate, verifier: verifier}
		for _, condition := range conditions {
			suppressed[condition] = true
		}
	}
	return verified, suppressed
}

func parameterizedGateDisabledConditions(candidates []parameterizedGateDisabledCandidate, region unreachableRegion) ([]int, string) {
	covered := make(map[int]bool, len(region.indexes))
	var conditions []int
	target := ""
	for _, candidate := range candidates {
		if target != "" && candidate.target != target {
			continue
		}
		if !coverUnreachableRegion(region, covered, candidate.start, candidate.end) {
			continue
		}
		target = candidate.target
		conditions = append(conditions, candidate.condition)
	}
	if len(covered) != len(region.indexes) {
		return nil, ""
	}
	return conditions, target
}

func verifyParameterizedGateDisabledRegions(kernelProof graph.CFGCertificate, gates map[string]gate2.ParameterizedReturnGate, candidates []parameterizedGateDisabledCandidate, regions []unreachableRegion) ([]gateDisabledVerification, map[int]bool) {
	verified := make([]gateDisabledVerification, len(regions))
	suppressed := map[int]bool{}
	if len(gates) == 0 || len(candidates) == 0 {
		return verified, suppressed
	}
	verifier := pksummary.CompileGateDisabledVerifier(kernelProof)
	for i, region := range regions {
		conditions, target := parameterizedGateDisabledConditions(candidates, region)
		gate, ok := gates[target]
		witness := graph.GateDisabledRegion{Conditions: conditions, Nodes: region.indexes}
		if len(conditions) == 0 || !ok || !verifier.CertifiesParameterized(gate, witness) {
			continue
		}
		verified[i] = gateDisabledVerification{conditions: conditions, parameterizedGate: gate, verifier: verifier}
		for _, condition := range conditions {
			suppressed[condition] = true
		}
	}
	return verified, suppressed
}

func verifyNestedParameterizedGateRegions(nodes []flowcfg.Node, candidates []parameterizedGateDisabledCandidate, regions []unreachableRegion, verified []gateDisabledVerification) ([]nestedParameterizedGateVerification, map[int]bool) {
	var nested []nestedParameterizedGateVerification
	suppressed := map[int]bool{}
	for i, parentRegion := range regions {
		if i >= len(verified) {
			continue
		}
		for _, candidate := range candidates {
			verification, ok := nestedParameterizedGateCandidate(nodes, parentRegion, verified[i], candidate)
			if ok {
				nested = append(nested, verification)
				suppressed[candidate.condition] = true
			}
		}
	}
	return nested, suppressed
}

func verifyParameterizedGateConditions(kernelProof graph.CFGCertificate, gates map[string]gate2.ParameterizedReturnGate, candidates []parameterizedGateConditionCandidate) ([]parameterizedGateConditionVerification, map[int]bool) {
	var verified []parameterizedGateConditionVerification
	suppressed := map[int]bool{}
	if len(gates) == 0 || len(candidates) == 0 {
		return verified, suppressed
	}
	verifier := pksummary.CompileGateDisabledVerifier(kernelProof)
	for _, candidate := range candidates {
		gate, ok := gates[candidate.target]
		if !ok || !verifier.CertifiesParameterizedCondition(gate, candidate.condition) {
			continue
		}
		verified = append(verified, parameterizedGateConditionVerification{condition: candidate.condition, gate: gate, verifier: verifier})
		suppressed[candidate.condition] = true
	}
	return verified, suppressed
}

func verifyNestedParameterizedGateConditions(candidates []parameterizedGateConditionCandidate, regions []unreachableRegion, verified []gateDisabledVerification) ([]parameterizedGateConditionVerification, map[int]bool) {
	var nested []parameterizedGateConditionVerification
	suppressed := map[int]bool{}
	for i, parentRegion := range regions {
		if i >= len(verified) {
			continue
		}
		parent := verified[i]
		if parent.parameterizedGate.Name() == "" || parent.verifier == nil {
			continue
		}
		witness := graph.GateDisabledRegion{Conditions: parent.conditions, Nodes: parentRegion.indexes}
		for _, candidate := range candidates {
			if !containsUnreachableIndex(parentRegion, candidate.condition) || containsInt(parent.conditions, candidate.condition) || candidate.target != parent.parameterizedGate.Name() {
				continue
			}
			if !parent.verifier.CertifiesParameterizedNestedCondition(parent.parameterizedGate, witness, candidate.condition) {
				continue
			}
			nested = append(nested, parameterizedGateConditionVerification{
				condition: candidate.condition, gate: parent.parameterizedGate, parent: witness, nested: true, verifier: parent.verifier,
			})
			suppressed[candidate.condition] = true
		}
	}
	return nested, suppressed
}

func nestedParameterizedGateCandidate(nodes []flowcfg.Node, parentRegion unreachableRegion, parent gateDisabledVerification, candidate parameterizedGateDisabledCandidate) (nestedParameterizedGateVerification, bool) {
	if parent.parameterizedGate.Name() == "" || parent.verifier == nil || !containsUnreachableIndex(parentRegion, candidate.condition) ||
		containsInt(parent.conditions, candidate.condition) || candidate.target != parent.parameterizedGate.Name() {
		return nestedParameterizedGateVerification{}, false
	}
	region, ok := reportableSyntacticBody(nodes, candidate.start, candidate.end)
	if !ok {
		return nestedParameterizedGateVerification{}, false
	}
	witness := graph.ParameterizedNestedRegion{
		Condition: candidate.condition, Nodes: region.indexes,
		Parent: graph.GateDisabledRegion{Conditions: parent.conditions, Nodes: parentRegion.indexes},
	}
	if !parent.verifier.CertifiesParameterizedNested(parent.parameterizedGate, witness) {
		return nestedParameterizedGateVerification{}, false
	}
	return nestedParameterizedGateVerification{
		region: region,
		verification: gateDisabledVerification{
			conditions: []int{candidate.condition}, parameterizedGate: parent.parameterizedGate,
			nested: witness, isNested: true, verifier: parent.verifier,
		},
	}, true
}

func containsUnreachableIndex(region unreachableRegion, index int) bool {
	for _, current := range region.indexes {
		if current == index {
			return true
		}
	}
	return false
}

func containsInt(values []int, wanted int) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func reportableSyntacticBody(nodes []flowcfg.Node, start, end int) (unreachableRegion, bool) {
	if start < 0 || end > len(nodes) || start >= end {
		return unreachableRegion{}, false
	}
	region := unreachableRegion{indexes: make([]int, 0, end-start)}
	for index := start; index < end; index++ {
		if reportableCFGNode(nodes[index]) {
			region.indexes = append(region.indexes, index)
		}
	}
	return region, len(region.indexes) != 0
}

func mergeGateDisabledRegions(regions, gateRegions []unreachableRegion, verified []gateDisabledVerification) ([]unreachableRegion, []gateDisabledVerification) {
	type report struct {
		region unreachableRegion
		gate   gateDisabledVerification
	}
	reports := make([]report, len(regions))
	for i, region := range regions {
		reports[i].region = region
	}
	for i, region := range gateRegions {
		if i >= len(verified) || len(verified[i].conditions) == 0 {
			continue
		}
		merged := false
		for j := range reports {
			if sameUnreachableRegion(reports[j].region, region) {
				reports[j].gate = verified[i]
				merged = true
				break
			}
		}
		if !merged {
			reports = append(reports, report{region: region, gate: verified[i]})
		}
	}
	sort.Slice(reports, func(i, j int) bool {
		return reports[i].region.indexes[0] < reports[j].region.indexes[0]
	})
	regions = make([]unreachableRegion, len(reports))
	verified = make([]gateDisabledVerification, len(reports))
	for i, report := range reports {
		regions[i], verified[i] = report.region, report.gate
	}
	return regions, verified
}

func preserveGateDisabledRegions(regions []unreachableRegion, gates []gateDisabledVerification, previousRegions []unreachableRegion, previous []gateDisabledVerification) []gateDisabledVerification {
	for i, region := range regions {
		if i < len(gates) && len(gates[i].conditions) != 0 {
			continue
		}
		for j, previousRegion := range previousRegions {
			if j < len(previous) && len(previous[j].conditions) != 0 && sameUnreachableRegion(region, previousRegion) {
				gates[i] = previous[j]
				break
			}
		}
	}
	return gates
}

func sameUnreachableRegion(left, right unreachableRegion) bool {
	if len(left.indexes) != len(right.indexes) {
		return false
	}
	for i := range left.indexes {
		if left.indexes[i] != right.indexes[i] {
			return false
		}
	}
	return true
}

func reachableLiteralDisabledBounds(nodes []flowcfg.Node, reachable []bool, condition int) (int, int, bool) {
	if condition >= len(reachable) || !reachable[condition] {
		return 0, 0, false
	}
	value, literal := literalCFGCondition(nodes[condition])
	if !literal {
		return 0, 0, false
	}
	return literalDisabledNodeBounds(nodes, condition, value)
}

func coverUnreachableRegion(region unreachableRegion, covered map[int]bool, start, end int) bool {
	added := false
	for _, index := range region.indexes {
		if index >= start && index < end && !covered[index] {
			covered[index], added = true, true
		}
	}
	return added
}

func literalDisabledNodeBounds(nodes []flowcfg.Node, at, value int) (int, int, bool) {
	start, end, ok := literalDisabledNodeSpan(nodes, at, value)
	return start, end, ok && start < end
}

func literalDisabledNodeSpan(nodes []flowcfg.Node, at, value int) (int, int, bool) {
	switch nodes[at].Command() {
	case "SIF":
		if value == 0 && at+1 < len(nodes) {
			return at + 1, at + 2, true
		}
		return 0, 0, false
	case "IF", "ELSEIF":
		bodyEnd, blockEnd, ok := flowConditionalBounds(nodes, at)
		if !ok {
			return 0, 0, false
		}
		if value == 0 {
			return at + 1, bodyEnd, true
		}
		return bodyEnd, blockEnd, true
	default:
		return 0, 0, false
	}
}

func flowConditionalBounds(nodes []flowcfg.Node, at int) (int, int, bool) {
	depth, bodyEnd := 0, -1
	for index := at + 1; index < len(nodes); index++ {
		switch nodes[index].Command() {
		case "IF":
			depth++
		case "ENDIF":
			if depth == 0 {
				if bodyEnd < 0 {
					bodyEnd = index
				}
				return bodyEnd, index, true
			}
			depth--
		case "ELSEIF", "ELSE":
			if depth == 0 && bodyEnd < 0 {
				bodyEnd = index
			}
		}
	}
	return 0, 0, false
}

func reportUnreachableRegions(r *WorkResult, analysis cfgAnalysis, cfgProof ProofCFGCertificate, regions []unreachableRegion, verification unreachableRegionVerification) map[int]bool {
	covered := map[int]bool{}
	candidates := collectLiteralDisabledCandidates(analysis.nodes, analysis.reachable)
	constCandidates := collectConstDisabledCandidates(analysis.nodes, analysis.reachable)
	var verifier *graph.LiteralDisabledVerifier
	var constVerifier *pkclaims.ConstDisabledVerifier
	witnessCompiler := pkclaims.CompileUnreachableWitnesses(verification.kernelProof)
	for i, region := range regions {
		first := analysis.nodes[region.indexes[0]].Location()
		last := analysis.nodes[region.indexes[len(region.indexes)-1]].Location()
		conditions := literalDisabledConditions(candidates, region)
		if reportLiteralDisabledRegion(r, verification.kernelProof, region, first, last, conditions, &verifier) {
			continue
		}
		constConditions, evidence := constDisabledConditions(constCandidates, region)
		if reportConstDisabledRegion(r, verification.kernelProof, region, regionLocations{first: first, last: last}, constConditions, evidence, &constVerifier) {
			continue
		}
		if i < len(verification.gates) && reportGateDisabledRegion(r, analysis, region, regionLocations{first: first, last: last}, verification.gates[i]) {
			continue
		}
		witness, _ := witnessCompiler.Witness(region.indexes)
		if redundantEmptyCaseRegion(witness) {
			continue
		}
		if reportOptionalFallbackRegion(
			r, cfgProof, verification.reachable, region,
			regionLocations{first: first, last: last}, witness,
		) {
			continue
		}
		if reportGenericUnreachableRegion(
			r, analysis, cfgProof, verification.reachable, region,
			regionLocations{first: first, last: last}, witness,
		) {
			markRegionCovered(covered, region)
		}
	}
	return covered
}

func markRegionCovered(covered map[int]bool, region unreachableRegion) {
	for _, index := range region.indexes {
		covered[index] = true
	}
}

func redundantEmptyCaseRegion(witness pkclaims.UnreachableWitness) bool {
	if !witness.EmptyCaseComplete || len(witness.Causes) == 0 {
		return false
	}
	for _, cause := range witness.Causes {
		if cause.Kind != pkclaims.UnreachableCauseEmptyCase {
			return false
		}
	}
	return true
}

func reportGateDisabledRegion(r *WorkResult, analysis cfgAnalysis, region unreachableRegion, at regionLocations, verification gateDisabledVerification) bool {
	if len(verification.conditions) == 0 || verification.verifier == nil {
		return false
	}
	message := fmt.Sprintf("certified literal-return function disables a region of %d executable statements (lines %d-%d)", len(region.indexes), at.first.Line, at.last.Line)
	if verification.parameterizedGate.Name() != "" {
		message = fmt.Sprintf("certified literal-argument function gate disables a region of %d executable statements (lines %d-%d)", len(region.indexes), at.first.Line, at.last.Line)
	}
	if !AddProofClaim(r, at.first, proofClaim{
		kind: flowreport.ProofGateDisabled, gateConditions: verification.conditions,
		gate: verification.gate, parameterizedGate: verification.parameterizedGate,
		nestedParameterized: verification.nested, isNestedParameterized: verification.isNested,
		gateVerifier: verification.verifier, indexes: region.indexes,
		severity: flowreport.Info, code: "ERA219", message: message,
		proofKind: "rule", facts: []string{message},
	}) {
		return false
	}
	if verification.parameterizedGate.Name() != "" {
		conditionIndex := verification.conditions[0]
		condition := analysis.nodes[conditionIndex].Location()
		r.Audit.LiteralArgumentGate(conditionIndex, condition, at.first, at.last, region, analysis.nodes, verification.parameterizedGate)
	}
	return true
}

func reportParameterizedGateCondition(r *WorkResult, analysis cfgAnalysis, verification parameterizedGateConditionVerification) bool {
	if verification.verifier == nil {
		return false
	}
	at := analysis.nodes[verification.condition].Location()
	message := "certified literal-argument function condition is always false; its branch has no executable statements"
	if !AddProofClaim(r, at, proofClaim{
		kind: flowreport.ProofGateCondition, gateCondition: verification.condition, parameterizedGate: verification.gate,
		gateVerifier: verification.verifier, nestedParent: verification.parent, isNestedParameterized: verification.nested,
		severity: flowreport.Info, code: "ERA219", message: message, proofKind: "rule", facts: []string{message},
	}) {
		return false
	}
	r.Audit.LiteralArgumentGate(verification.condition, at, at, at, unreachableRegion{}, analysis.nodes, verification.gate)
	return true
}

func reportLiteralDisabledRegion(r *WorkResult, kernelProof graph.CFGCertificate, region unreachableRegion, first, last flowir.Location, conditions []int, verifier **graph.LiteralDisabledVerifier) bool {
	if len(conditions) == 0 {
		return false
	}
	if *verifier == nil {
		*verifier = pksummary.CompileLiteralDisabledVerifier(kernelProof)
	}
	message := fmt.Sprintf("literal condition disables a region of %d executable statements (lines %d-%d)", len(region.indexes), first.Line, last.Line)
	return AddProofClaim(r, first, proofClaim{
		kind: flowreport.ProofLiteralDisabled, literalConditions: conditions, literalVerifier: *verifier, indexes: region.indexes,
		severity: flowreport.Info, code: "ERA217", message: message, proofKind: "rule", facts: []string{message},
	})
}

func reportConstDisabledRegion(r *WorkResult, kernelProof graph.CFGCertificate, region unreachableRegion, at regionLocations, conditions []int, evidence []proofsource.ConstDeclarationEvidence, verifier **pkclaims.ConstDisabledVerifier) bool {
	if len(conditions) == 0 {
		return false
	}
	if *verifier == nil {
		*verifier = pkclaims.CompileConstDisabledVerifier(kernelProof)
	}
	message := fmt.Sprintf("certified CONST declaration disables a region of %d executable statements (lines %d-%d)", len(region.indexes), at.first.Line, at.last.Line)
	return AddProofClaim(r, at.first, proofClaim{
		kind: flowreport.ProofConstDisabled, constConditions: conditions, constEvidence: evidence,
		constVerifier: *verifier, indexes: region.indexes, severity: flowreport.Info, code: "ERA218",
		message: message, proofKind: "rule", facts: []string{message},
	})
}

func reportOptionalFallbackRegion(
	r *WorkResult,
	cfgProof ProofCFGCertificate,
	proofReachable []bool,
	region unreachableRegion,
	at regionLocations,
	witness pkclaims.UnreachableWitness,
) bool {
	if !witness.OptionalFallbackComplete || !onlyOptionalFallbackCauses(witness.Causes) {
		return false
	}
	message := fmt.Sprintf(
		"known TRY target leaves a CATCH fallback of %d executable statements inactive (lines %d-%d)",
		len(region.indexes), at.first.Line, at.last.Line,
	)
	return AddProofClaim(r, at.first, proofClaim{
		kind: flowreport.ProofUnreachable, cfg: cfgProof, verifiedReachable: proofReachable, indexes: region.indexes,
		severity: flowreport.Info, code: "ERA220", message: message, proofKind: "rule", facts: []string{message},
	})
}

func onlyOptionalFallbackCauses(causes []pkclaims.UnreachableCause) bool {
	if len(causes) == 0 {
		return false
	}
	for _, cause := range causes {
		if cause.Kind != pkclaims.UnreachableCauseOptionalFallback {
			return false
		}
	}
	return true
}

func reportGenericUnreachableRegion(r *WorkResult, analysis cfgAnalysis, cfgProof ProofCFGCertificate, proofReachable []bool, region unreachableRegion, at regionLocations, witness pkclaims.UnreachableWitness) bool {
	message := fmt.Sprintf("unreachable region contains %d executable statements (lines %d-%d) after explicit control flow or proven branch pruning", len(region.indexes), at.first.Line, at.last.Line)
	if AddProofClaim(r, at.first, proofClaim{
		kind: flowreport.ProofUnreachable, cfg: cfgProof, verifiedReachable: proofReachable, indexes: region.indexes,
		severity: flowreport.Warn, code: "ERA200", message: message, proofKind: "rule", facts: []string{message},
	}) {
		if r.Audit != nil {
			r.Audit.Region(at.first, at.last, message, region, analysis, witness)
		}
		return true
	}
	return false
}

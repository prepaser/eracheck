package claims

import (
	"sort"

	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

type UnreachableCauseKind string

const (
	UnreachableCauseExplicitTransfer    UnreachableCauseKind = "explicit-transfer"
	UnreachableCauseBranch              UnreachableCauseKind = "branch"
	UnreachableCauseNonReturning        UnreachableCauseKind = "nonreturn"
	UnreachableCauseOptionalFallback    UnreachableCauseKind = "optional-fallback"
	UnreachableCauseEmptyCase           UnreachableCauseKind = "empty-case-range"
	UnreachableCauseStructuralAmbiguity UnreachableCauseKind = "structural-ambiguity"
)

type UnreachableCause struct {
	Kind   UnreachableCauseKind
	Source int
}

type UnreachableWitness struct {
	Nodes                    []int
	Causes                   []UnreachableCause
	OptionalFallbackComplete bool
	EmptyCaseComplete        bool
}

type UnreachableWitnessCompiler struct {
	nodes     []Node
	reachable []bool
	potential [][]int
	frontier  []unreachableFrontier
	optional  []bool
	emptyCase []bool
}

type unreachableFrontier struct {
	target int
	cause  UnreachableCause
}

type witnessGraphs struct {
	exact, conservative, transferFree, optionalFallback, emptyCase *CompiledCFG
}

func CompileUnreachableWitnesses(certificate CFGCertificate, exits pklineage.GraphicsExits) *UnreachableWitnessCompiler {
	nodes := authenticatedWitnessCFGNodes(certificate)
	exact := Compile(certificate)
	nonReturning := exits.Overrides(certificate)
	reachable := exact.Reachable(nonReturning)
	conservative := Compile(withUnknownConditions(certificate))
	transferFree := Compile(withoutExplicitTransfers(certificate, nodes))
	optionalFallback := exact
	if hasDefiniteTryFallbackWithAuthority(nodes, certificate.Available, certificate.NamePolicy, certificate.Authority, certificate.SyntaxPolicy) {
		optionalFallback = Compile(withUnknownTryFallbacks(certificate))
	}
	emptyCase := exact
	if hasEmptyCaseRange(nodes) {
		emptyCase = Compile(withUnknownEmptyCases(certificate))
	}
	graphs := witnessGraphs{exact, conservative, transferFree, optionalFallback, emptyCase}
	potential := mergedWitnessEdges(graphs, nodes)
	return &UnreachableWitnessCompiler{
		nodes:     nodes,
		reachable: reachable,
		potential: potential,
		optional:  optionalFallback.Reachable(nonReturning),
		emptyCase: emptyCase.Reachable(nonReturning),
		frontier: unreachableFrontiers(
			nodes, graphs, potential, reachable, nonReturning,
		),
	}
}

func hasEmptyCaseRange(nodes []Node) bool {
	for _, node := range nodes {
		if node.EmptyCase() {
			return true
		}
	}
	return false
}

func hasDefiniteTryFallbackWithAuthority(nodes []Node, available map[string]bool, policy NamePolicy, authority *CFGAuthority, syntaxes ...SyntaxPolicy) bool {
	for _, node := range nodes {
		switch node.Command {
		case "TRYCCALL", "TRYCCALLFORM", "TRYCJUMP", "TRYCJUMPFORM":
			target, known := policy.Normalize(NameFunctions, node.Target)
			definite := available[target]
			if authority != nil {
				definite, known = authority.ResolveFor(policy, target, syntaxes...)
			}
			if known && definite {
				return true
			}
		case "TRYCGOTO", "TRYCGOTOFORM":
			target, known := policy.Normalize(NameLabels, node.Target)
			_, definite := declaredTryCGotoTarget(nodes, target, policy)
			if known && target != "" && definite {
				return true
			}
		}
	}
	return false
}

func (c *UnreachableWitnessCompiler) Witness(indexes []int) (UnreachableWitness, bool) {
	if c == nil || len(indexes) == 0 {
		return UnreachableWitness{}, false
	}
	nodes := append([]int(nil), indexes...)
	sort.Ints(nodes)
	for i, index := range nodes {
		if index < 0 || index >= len(c.nodes) || index >= len(c.reachable) || c.reachable[index] || i > 0 && nodes[i-1] == index {
			return UnreachableWitness{}, false
		}
	}
	wanted := make([]bool, len(c.nodes))
	for _, index := range nodes {
		wanted[index] = true
	}
	causes := make([]UnreachableCause, 0, len(c.frontier))
	for _, frontier := range c.frontier {
		if c.reachesWanted(frontier.target, wanted) {
			causes = append(causes, frontier.cause)
		}
	}
	if len(causes) == 0 {
		causes = append(causes, UnreachableCause{
			Kind: UnreachableCauseStructuralAmbiguity, Source: c.closestReachableSource(nodes[0]),
		})
	}
	causes = canonicalUnreachableCauses(causes)
	return UnreachableWitness{
		Nodes: nodes, Causes: causes,
		OptionalFallbackComplete: allWitnessNodesReachable(nodes, c.optional),
		EmptyCaseComplete:        allWitnessNodesReachable(nodes, c.emptyCase),
	}, true
}

func allWitnessNodesReachable(nodes []int, reachable []bool) bool {
	if len(nodes) == 0 || len(reachable) == 0 {
		return false
	}
	for _, node := range nodes {
		if node < 0 || node >= len(reachable) || !reachable[node] {
			return false
		}
	}
	return true
}

func authenticatedWitnessCFGNodes(certificate CFGCertificate) []Node {
	return engine.AuthenticatedWitnessNodes(certificate)
}

func withUnknownConditions(certificate CFGCertificate) CFGCertificate {
	return certificate.WithUnknownConditions()
}

func withoutExplicitTransfers(certificate CFGCertificate, nodes []Node) CFGCertificate {
	certificate.Nodes = append([]Node(nil), certificate.Nodes...)
	for i := range certificate.Nodes {
		if explicitTransfer(nodes[i].Command) {
			certificate.Nodes[i] = Node{Source: "PRINTL"}
		}
	}
	return certificate
}

func withUnknownTryFallbacks(certificate CFGCertificate) CFGCertificate {
	return certificate.WithUnknownTryFallbacks()
}

func withUnknownEmptyCases(certificate CFGCertificate) CFGCertificate {
	return certificate.WithUnknownEmptyCases()
}

func mergedWitnessEdges(graphs witnessGraphs, nodes []Node) [][]int {
	count := len(nodes)
	result := make([][]int, count)
	for source := 0; source < count; source++ {
		result[source] = appendCompiledTargets(result[source], graphs.exact, source, count)
		result[source] = appendCompiledTargets(result[source], graphs.conservative, source, count)
		// Replacing transfers invalidates source-bound label resolution elsewhere in the replay.
		if explicitTransfer(nodes[source].Command) {
			result[source] = appendCompiledTargets(result[source], graphs.transferFree, source, count)
		}
		result[source] = appendCompiledTargets(result[source], graphs.optionalFallback, source, count)
		if graphs.emptyCase != graphs.exact {
			result[source] = appendCompiledTargets(result[source], graphs.emptyCase, source, count)
		}
		sort.Ints(result[source])
	}
	return result
}

func appendCompiledTargets(targets []int, graph *CompiledCFG, source, count int) []int {
	for _, target := range graph.Successors(source) {
		if int(target) < count {
			targets = appendUniqueTarget(targets, int(target))
		}
	}
	return targets
}

func appendUniqueTarget(targets []int, target int) []int {
	for _, existing := range targets {
		if existing == target {
			return targets
		}
	}
	return append(targets, target)
}

func unreachableFrontiers(
	nodes []Node,
	graphs witnessGraphs,
	potential [][]int,
	reachable []bool,
	nonReturning []bool,
) []unreachableFrontier {
	frontiers := make([]unreachableFrontier, 0)
	for source, targets := range potential {
		if source >= len(reachable) || !reachable[source] {
			continue
		}
		for _, target := range targets {
			if target < len(reachable) && reachable[target] {
				continue
			}
			frontiers = append(frontiers, unreachableFrontier{
				target: target,
				cause: UnreachableCause{
					Kind: frontierCause(
						nodes, graphs, nonReturning, source, target,
					),
					Source: source,
				},
			})
		}
	}
	return frontiers
}

func frontierCause(
	nodes []Node,
	graphs witnessGraphs,
	nonReturning []bool,
	source, target int,
) UnreachableCauseKind {
	if compiledNonReturning(graphs.exact, nonReturning, source) && compiledHasEdge(graphs.exact, source, target) {
		return UnreachableCauseNonReturning
	}
	if explicitTransfer(nodes[source].Command) && compiledHasEdge(graphs.transferFree, source, target) && !compiledHasEdge(graphs.exact, source, target) {
		return UnreachableCauseExplicitTransfer
	}
	if compiledHasEdge(graphs.conservative, source, target) && !compiledHasEdge(graphs.exact, source, target) {
		return UnreachableCauseBranch
	}
	if compiledHasEdge(graphs.optionalFallback, source, target) && !compiledHasEdge(graphs.exact, source, target) {
		return UnreachableCauseOptionalFallback
	}
	if graphs.emptyCase != graphs.exact && compiledHasEdge(graphs.emptyCase, source, target) && !compiledHasEdge(graphs.exact, source, target) {
		return UnreachableCauseEmptyCase
	}
	return UnreachableCauseStructuralAmbiguity
}

func compiledNonReturning(graph *CompiledCFG, supplied []bool, source int) bool {
	return graph.IsNonReturning(source) || source >= 0 && source < len(supplied) && supplied[source]
}

func compiledHasEdge(graph *CompiledCFG, source, target int) bool {
	for _, candidate := range graph.Successors(source) {
		if int(candidate) == target {
			return true
		}
	}
	return false
}

func explicitTransfer(command string) bool {
	return topologyStops(command) || command == "GOTO" || command == "GOTOFORM" || command == "RESTART" ||
		command == "BREAK" || command == "CONTINUE"
}

func (c *UnreachableWitnessCompiler) reachesWanted(start int, wanted []bool) bool {
	if start < 0 || start >= len(c.nodes) || start < len(c.reachable) && c.reachable[start] {
		return false
	}
	seen := make([]bool, len(c.nodes))
	work := []int{start}
	for len(work) > 0 {
		at := work[len(work)-1]
		work = work[:len(work)-1]
		if at < 0 || at >= len(c.nodes) || seen[at] || at < len(c.reachable) && c.reachable[at] {
			continue
		}
		if wanted[at] {
			return true
		}
		seen[at] = true
		work = append(work, c.potential[at]...)
	}
	return false
}

func (c *UnreachableWitnessCompiler) closestReachableSource(target int) int {
	for source := target - 1; source >= 0; source-- {
		if source < len(c.reachable) && c.reachable[source] {
			return source
		}
	}
	for source := 0; source < len(c.nodes); source++ {
		if source < len(c.reachable) && c.reachable[source] {
			return source
		}
	}
	return target
}

func canonicalUnreachableCauses(causes []UnreachableCause) []UnreachableCause {
	sort.Slice(causes, func(i, j int) bool {
		if causes[i].Source != causes[j].Source {
			return causes[i].Source < causes[j].Source
		}
		return causes[i].Kind < causes[j].Kind
	})
	result := causes[:0]
	for _, cause := range causes {
		if len(result) == 0 || result[len(result)-1] != cause {
			result = append(result, cause)
		}
	}
	return result
}

package cfg

import (
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"slices"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

// cfg is deliberately small: it models only source-level control transfer.
// Semantic checks can add edges without changing parsing or diagnostics code.
type Node struct {
	Binding                   execution.Binding     `json:"-"`
	Source                    *flowir.Source        `json:"-"`
	SourceIndex               uint32                `json:"-"`
	CommandName               string                `json:"-"`
	StatementKind             model.StatementKind   `json:"-"`
	Target                    string                `json:"-"`
	Expression                flowir.OperandIR      `json:"-"`
	Evaluated                 flowir.OperandSpan    `json:"-"`
	Scratch                   *Frame                `json:"-"`
	Guarded                   bool                  `json:"-"`
	Constant                  int                   `json:"-"`
	ConstKnown                bool                  `json:"-"`
	ForEmpty                  bool                  `json:"-"`
	ForKnown                  bool                  `json:"-"`
	UncertainOperands         bool                  `json:"-"`
	CaseConstructionMayMutate bool                  `json:"-"`
	ConditionTrue             int                   `json:"-"`
	ProofFacts                ConditionProofFacts   `json:"-"`
	ConfigProof               *ConfigConditionProof `json:"-"`
	OptionalTargetAbsent      bool                  `json:"-"`
	AbsentFormCall            *AbsentFormCall       `json:"-"`
	RawStringAssignment       bool                  `json:"-"`
	StringMayAlias            bool                  `json:"-"`
}

type ConfigConditionProof struct {
	Evidence []proofsource.ConstDeclarationEvidence `json:"-"`
}
type cfgOpen struct {
	cmd      string
	tryCmd   string
	start    int
	branches []int
	elseAt   int
	cases    []int
	catchAt  int
}

type cfgBuildContext struct {
	labels        map[string][]cfgLabel
	allLabels     []cfgLabel
	labelTargets  []int
	openLabels    []cfgLabel
	available     map[string]bool
	nonReturning  map[string]bool
	Engine        string `json:"-"`
	closedProfile bool
	namePolicy    pkpolicy.NamePolicy
}

type cfgLabel struct {
	name        string
	index       int
	conditional bool
	unknown     bool
	uncertain   bool
}

func NewCFGBuildContext(nodes []Node, available map[string]bool, closedProfile bool, policies ...pkpolicy.NamePolicy) cfgBuildContext {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	context := cfgBuildContext{labels: make(map[string][]cfgLabel), available: available, closedProfile: closedProfile, namePolicy: policy}
	depth := 0
	for index, node := range nodes {
		if node.Command() == "PPIF" {
			depth++
		}
		if node.Kind() == model.StatementLabel {
			label := cfgLabel{name: node.Name(), index: index, conditional: depth > 0 || node.UncertainOperands, unknown: node.UncertainOperands || node.Name() == "", uncertain: node.UncertainOperands}
			context.allLabels = append(context.allLabels, label)
			context.labelTargets = append(context.labelTargets, index)
			keys, known := policy.LabelKeys(label.name)
			if !known || label.unknown {
				context.openLabels = append(context.openLabels, label)
			} else {
				for _, key := range keys {
					context.labels[key] = append(context.labels[key], label)
				}
			}
		}
		if node.Command() == "PPENDIF" && depth > 0 {
			depth--
		}
	}
	return context
}

func CfgNodeIR(node Node) flowir.Statement {
	if node.Source != nil && int(node.SourceIndex) < node.Source.LineCount() {
		return node.Source.Line(int(node.SourceIndex))
	}
	return flowir.Statement{}
}

func CfgNodeSyntaxPolicy(node Node) pkpolicy.SyntaxPolicy {
	if node.Source != nil {
		return node.Source.SyntaxPolicy
	}
	return pkpolicy.SyntaxPolicy{}
}

func (node Node) Statement() flowir.SyntaxStatement {
	st := CfgNodeIR(node).Statement()
	if node.Target != "" {
		st.Target = node.Target
	}
	return st
}

func (node Node) Plan() execution.Plan {
	if node.Binding.ID != 0 {
		return node.Binding.Plan()
	}
	return execution.Bind(CfgNodeIR(node), node.Command())
}

func (node Node) Command() string {
	if node.CommandName != "" {
		return node.CommandName
	}
	return CfgNodeIR(node).Statement().Command
}

func (node Node) Kind() model.StatementKind {
	if node.StatementKind != model.StatementEmpty {
		return node.StatementKind
	}
	return CfgNodeIR(node).Statement().Kind
}

func (node Node) Calls() []string {
	if CfgNodeIR(node).UncertainOperands() {
		return nil
	}
	return CfgNodeIR(node).MetadataEvaluatedCallNames()
}

func (node Node) EffectCalls() []string {
	ir := CfgNodeIR(node)
	if ir.UncertainOperands() {
		return nil
	}
	st := ir.Statement()
	if strings.Contains(st.Text, `\@`) {
		return floweval.ExpressionEffectCalls(st)
	}
	return ir.MetadataEvaluatedCallNames()
}

func (node Node) Text() string {
	return CfgNodeIR(node).Statement().Text
}

func (node Node) Name() string {
	return CfgNodeIR(node).Statement().Name
}

func (node Node) TargetName() string {
	if node.Target != "" {
		return node.Target
	}
	return CfgNodeIR(node).Statement().Target
}

func (node Node) Operands() string {
	return node.Statement().Operands
}

func (node Node) Location() flowir.Location {
	return CfgNodeIR(node).Location()
}

type ConditionProofFact struct {
	Name  string          `json:"-"`
	Value flowvalue.Value `json:"-"`
}

type ConditionProofFacts []ConditionProofFact

func (ConditionProofFacts) NamePolicyNeutral() bool { return true }

func (ConditionProofFacts) LookupSummary(string) (pksummary.SummaryCallCapability, bool) {
	return pksummary.SummaryCallCapability{}, false
}

func (ConditionProofFacts) LookupSummaryEntry(string) (pksummary.SummaryCallCapability, bool) {
	return pksummary.SummaryCallCapability{}, false
}

func (f ConditionProofFacts) LookupFact(key flowstate.FactKey) (flowvalue.Value, bool) {
	index, found := slices.BinarySearchFunc(f, key.Name, func(current ConditionProofFact, name string) int {
		return strings.Compare(current.Name, name)
	})
	if !found {
		return flowvalue.Value{}, false
	}
	return f[index].Value, true
}

func (f ConditionProofFacts) RangeFacts(yield func(flowstate.FactKey, flowvalue.Value) bool) {
	for _, current := range f {
		if !yield(flowstate.NewFactKey(current.Name), current.Value) {
			return
		}
	}
}

func buildFunctionCFGTopologyWithContext(nodes []Node, context cfgBuildContext) ([]Node, []flowgraph.EdgeSet, []flowgraph.EdgeSet) {
	return BuildFunctionCFGTopologyWithContextIn(nodes, context, nil)
}

func BuildFunctionCFGTopologyWithContextIn(nodes []Node, context cfgBuildContext, skipScratch []flowgraph.EdgeSet) ([]Node, []flowgraph.EdgeSet, []flowgraph.EdgeSet) {
	nodes = append(nodes, Node{})
	edges := make([]flowgraph.EdgeSet, len(nodes))
	skipEdges := resizeCFGEdgeScratch(skipScratch, len(nodes))
	for i := range nodes {
		if i+1 < len(nodes) {
			edges[i] = flowgraph.NewCFGEdgeSet(i + 1)
			skipEdges[i] = flowgraph.NewCFGEdgeSet(i + 1)
		}
	}
	for i, node := range nodes {
		context.ApplyTopologyEdge(&edges[i], node)
	}
	return nodes, edges, skipEdges
}

func resizeCFGEdgeScratch(edges []flowgraph.EdgeSet, size int) []flowgraph.EdgeSet {
	if cap(edges) < size {
		return make([]flowgraph.EdgeSet, size)
	}
	edges = edges[:size]
	for i := range edges {
		edges[i].First, edges[i].Second, edges[i].Count = 0, 0, 0
		edges[i].Extra = edges[i].Extra[:0]
	}
	return edges
}

func (context cfgBuildContext) ApplyTopologyEdge(edges *flowgraph.EdgeSet, node Node) {
	cmd, target := node.Command(), node.TargetName()
	if node.UncertainOperands {
		switch cmd {
		case "GOTO", "GOTOFORM", "TRYGOTO", "TRYCGOTO", "TRYGOTOFORM", "TRYCGOTOFORM":
			return
		}
	}
	switch cmd {
	case "RETURN", "RETURNFORM", "RETURNF", "THROW", "QUIT", "FORCE_QUIT", "QUIT_AND_RESTART", "FORCE_QUIT_AND_RESTART", "LOADDATA", "BEGIN", "FORCE_BEGIN", "JUMP", "JUMPFORM":
		if !context.TerminalAvailable(cmd) {
			return
		}
		edges.Clear()
	case "GOTO", "GOTOFORM":
		edges.Clear()
		context.AddGotoEdge(edges, target, cmd == "GOTOFORM")
	case "TRYGOTO", "TRYGOTOFORM":
		context.AddOptionalGotoEdge(edges, target, strings.HasSuffix(cmd, "FORM"))
	case "TRYCGOTO", "TRYCGOTOFORM":
		context.AddGotoEdge(edges, target, strings.HasSuffix(cmd, "FORM"))
	case "TRYJUMP", "TRYJUMPFORM":
		if context.FunctionTargetExists(target) {
			edges.Clear()
		}
	case "RESTART":
		*edges = flowgraph.NewCFGEdgeSet(0)
	}
}

func (context cfgBuildContext) TerminalAvailable(command string) bool {
	spec, ok := contracts.Builtin(command)
	if !ok || !contracts.CallableBuiltin(command) {
		return true
	}
	return contracts.BuiltinCommandSemanticsAvailable(spec, context.Engine)
}

func (context cfgBuildContext) FunctionTargetExists(target string) bool {
	name, ok := context.namePolicy.Normalize(pkpolicy.NameFunctions, target)
	return ok && name != "" && context.available != nil && context.available[name]
}

func (context cfgBuildContext) AddOptionalGotoEdge(edges *flowgraph.EdgeSet, target string, dynamic bool) {
	if dynamic && target == "" {
		context.addAllLabelEdges(edges)
		return
	}
	var possible flowgraph.EdgeSet
	definite := context.addLabelTargets(&possible, target)
	if definite {
		edges.Clear()
	}
	edges.AddAll(possible.Targets())
}

func (context cfgBuildContext) AddGotoEdge(edges *flowgraph.EdgeSet, target string, dynamic bool) {
	if dynamic && target == "" {
		context.addAllLabelEdges(edges)
		return
	}
	context.addLabelTargets(edges, target)
}

func (context cfgBuildContext) addAllLabelEdges(edges *flowgraph.EdgeSet) {
	edges.AddAll(context.labelTargets)
}

func (context cfgBuildContext) eachLabelCandidate(target string, visit func(cfgLabel)) {
	if keys, known := context.namePolicy.LabelKeys(target); known && target != "" {
		for _, key := range keys {
			for _, label := range context.labels[key] {
				visit(label)
			}
		}
		for _, label := range context.openLabels {
			visit(label)
		}
		return
	}
	for _, label := range context.allLabels {
		visit(label)
	}
}

func (context cfgBuildContext) addLabelTargets(edges *flowgraph.EdgeSet, target string) bool {
	if target == "" {
		return false
	}
	definite := false
	var inline [8]int
	targets := inline[:0]
	add := func(label cfgLabel) {
		possible, certain := context.namePolicy.LabelRelation(label.name, target)
		if label.unknown {
			possible, certain = true, false
		}
		if possible {
			targets = append(targets, label.index)
			definite = definite || certain && !label.conditional
		}
	}
	context.eachLabelCandidate(target, add)
	edges.AddAll(targets)
	return definite
}

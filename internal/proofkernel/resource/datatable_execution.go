package resource

import (
	"fmt"
	"maps"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type DataTableFailure string

const (
	DTNoFailure     DataTableFailure = ""
	DTZeroDivisor   DataTableFailure = "zero"
	DTOverflow      DataTableFailure = "overflow"
	DTArrayBounds   DataTableFailure = "bounds"
	DTNumericDomain DataTableFailure = "domain"
	DTWrongType     DataTableFailure = "type"
)

type DataTableOutcome struct {
	Completion expr.Completion
	Failure    DataTableFailure
	Writes     map[string]int
}

type DataTableExecutionPlan struct {
	catalog      *source.DeclarationCatalog
	availability *source.FunctionAvailability
	snapshot     source.FunctionSnapshot
	shapes       *source.VariableShapeIndex
	lines        map[uint64]source.Line
	positions    map[uint64]int
	owner        string
	identity     string
	digest       string
	profile      EngineProfile
	names        NamePolicy
	syntax       SyntaxPolicy
}

type DataTableExecution struct {
	*DataTableExecutionPlan
	states map[string]bool
	last   int
}

func PrepareDataTableExecution(catalog *source.DeclarationCatalog, availability *source.FunctionAvailability, owner, identity string, profile EngineProfile, names NamePolicy, options SyntaxPolicy) (*DataTableExecutionPlan, bool) {
	if profile != value.EngineEmueraEM || catalog == nil || availability == nil || !availability.Valid() ||
		!availability.SyntaxMatches(options) || availability.PolicyRevision() != names.Revision() ||
		!catalog.HasPrivateSnapshot() && !catalog.SnapshotCurrent() {
		return nil, false
	}
	if !availability.Compatible(source.CompileFunctionAvailability(catalog, options)) {
		return nil, false
	}
	snapshot, ok := catalog.InspectFunctionSnapshot(owner)
	if !ok || !snapshot.Valid() {
		return nil, false
	}
	header := snapshot.Header()
	if fmt.Sprintf("%s:%d:%s", snapshot.Identity(), header.Line, strings.TrimSpace(header.Text)) != identity {
		return nil, false
	}
	index := catalog.SourceIndex()
	shapes, ok := source.CompileVariableShapes(index, names, options, profile)
	if !ok {
		return nil, false
	}
	result := &DataTableExecutionPlan{catalog: catalog, availability: availability, snapshot: snapshot, shapes: shapes,
		lines: make(map[uint64]source.Line), positions: make(map[uint64]int), owner: owner,
		identity: identity, digest: index.SourceDigest(), profile: profile, names: names, syntax: options}
	for _, line := range snapshot.Body() {
		if !line.Active {
			continue
		}
		if line.Ambiguous || line.ID == 0 {
			return nil, false
		}
		if _, exists := result.lines[line.ID]; exists {
			return nil, false
		}
		result.lines[line.ID] = line
		result.positions[line.ID] = len(result.positions)
	}
	return result, true
}

func (p *DataTableExecutionPlan) New() (*DataTableExecution, bool) {
	if p == nil || !p.availability.Valid() || !p.snapshot.Valid() ||
		!p.catalog.HasPrivateSnapshot() && !p.catalog.SnapshotCurrent() {
		return nil, false
	}
	return &DataTableExecution{DataTableExecutionPlan: p, states: make(map[string]bool), last: -1}, true
}

func (s *DataTableExecution) Fork() (*DataTableExecution, bool) {
	if s == nil || s.DataTableExecutionPlan == nil {
		return nil, false
	}
	next, ok := s.DataTableExecutionPlan.New()
	if !ok {
		return nil, false
	}
	next.states, next.last = maps.Clone(s.states), s.last
	return next, true
}

type dataTableExecutionSources struct {
	line     source.Line
	digest   string
	identity string
}

func (s dataTableExecutionSources) LookupEvaluationSource(statement uint32) (string, bool) {
	return s.line.Text, uint64(statement) == s.line.ID
}

func (s dataTableExecutionSources) LookupEvaluationContext(statement uint32) (string, string, bool) {
	return s.digest, s.identity, uint64(statement) == s.line.ID
}

type dataTableExecutionShapes struct {
	index     *source.VariableShapeIndex
	owner     string
	identity  string
	statement uint32
}

func (s dataTableExecutionShapes) LookupArrayDeclaration(string) (source.Declaration, bool) {
	return source.Declaration{}, false
}

func (s dataTableExecutionShapes) LookupVariableShape(name string) (source.VariableShapeCapability, uint32, bool) {
	shape, ok := s.index.LookupAt(s.owner, name, s.identity)
	return shape, s.statement, ok
}

type dataTableExecutionFacts map[string]expr.Fact

func (f dataTableExecutionFacts) Lookup(name string) (expr.Fact, bool) {
	fact, ok := f[name]
	return fact, ok
}

func (s *DataTableExecution) certificate(input string, line source.Line, values map[string]int) (expr.ExprCertificate, bool) {
	input = syntax.TrimSpace(input, s.syntax)
	root, ok := syntax.ParseExecution(syntax.NewArena(), input, s.names, s.syntax)
	if !ok || line.ID > uint64(^uint32(0)) {
		return expr.ExprCertificate{}, false
	}
	certificate := expr.ExprCertificate{
		Source: input, Nodes: []expr.ExprNode{{}}, FunctionOwner: s.owner,
		Profile: s.profile, NamePolicy: s.names, SyntaxPolicy: s.syntax, ArrayCatalogDigest: s.digest,
		EvaluationSources: dataTableExecutionSources{line: line, digest: s.digest, identity: s.identity},
		ArrayDeclarations: dataTableExecutionShapes{index: s.shapes, owner: s.owner, identity: s.identity, statement: uint32(line.ID)},
	}
	facts := make(dataTableExecutionFacts)
	var lower func(syntax.Ref) (uint32, bool)
	lower = func(ref syntax.Ref) (uint32, bool) {
		node := ref.Node()
		out := expr.ExprNode{Symbol: ref.Symbol()}
		switch node.Kind {
		case syntax.Integer:
			out.Kind, out.Provenance, out.Value = expr.ExprInteger, expr.LiteralProvenance, value.Constant(node.Value)
		case syntax.String:
			out.Kind, out.Provenance, out.Value = expr.ExprString, expr.LiteralProvenance, value.String(ref.Symbol())
		case syntax.Identifier:
			name, known := s.names.Normalize(policy.NameVariables, ref.Symbol())
			integer, found := values[name]
			if !known || !found {
				return 0, false
			}
			out.Kind, out.Provenance, out.Value, out.Auth, out.Present = expr.ExprFact, expr.MutableFactProvenance, value.Constant(integer), name, true
			facts[ref.Symbol()] = expr.Fact{Value: out.Value, Auth: out.Auth}
		case syntax.Unary, syntax.Binary, syntax.Conditional:
			out.Kind = expr.ExprUnary
			if node.Kind == syntax.Binary {
				out.Kind = expr.ExprBinary
			} else if node.Kind == syntax.Conditional {
				out.Kind = expr.ExprConditional
			}
			for _, child := range []struct {
				source syntax.ID
				target *uint32
			}{{node.Left, &out.Left}, {node.Right, &out.Right}, {node.Third, &out.Third}} {
				if child.source != 0 {
					var valid bool
					*child.target, valid = lower(ref.Child(child.source))
					if !valid {
						return 0, false
					}
				}
			}
		default:
			return 0, false
		}
		certificate.Nodes = append(certificate.Nodes, out)
		return uint32(len(certificate.Nodes) - 1), true
	}
	certificate.Root, ok = lower(root)
	certificate.Facts = facts
	return certificate, ok && expr.VerifySourceExpression(certificate.Source, certificate)
}

func (s *DataTableExecution) Step(statement uint64, values map[string]int) DataTableOutcome {
	if s == nil || s.DataTableExecutionPlan == nil || !s.availability.Valid() || !s.snapshot.Valid() ||
		!s.catalog.HasPrivateSnapshot() && !s.catalog.SnapshotCurrent() {
		return DataTableOutcome{}
	}
	line, found := s.lines[statement]
	if !found || s.positions[statement] <= s.last {
		return DataTableOutcome{}
	}
	s.last = s.positions[statement]
	command, raw := sourceCommandWithPolicy(syntax.TrimSpace(line.Text, s.syntax), s.syntax)
	switch command {
	case "DT_RELEASE", "DT_CREATE":
		transitions, ok := Transitions(line.Text, s.profile, s.names, s.syntax, s.availability)
		if !ok || len(transitions) != 1 {
			return DataTableOutcome{}
		}
		key := transitions[0].Name
		if command == "DT_CREATE" {
			present, known := s.states[key]
			if !known || present {
				return DataTableOutcome{}
			}
		}
		s.states[key] = command == "DT_CREATE"
		return DataTableOutcome{Completion: expr.CompletionNormal}
	case "DT_COLUMN_OPTIONS":
		return s.options(line, raw, values)
	default:
		return DataTableOutcome{}
	}
}

func (s *DataTableExecution) options(line source.Line, raw string, values map[string]int) DataTableOutcome {
	name, known := verifierBuiltinName("DT_COLUMN_OPTIONS", s.names, s.availability)
	if !known || name != "DT_COLUMN_OPTIONS" {
		return DataTableOutcome{}
	}
	args, parsed := syntax.SplitTopLevel(raw)
	if !parsed || !DataTableOptionsArguments(args, s.syntax) {
		return DataTableOutcome{}
	}
	var names [2]string
	steps, _ := contracts.OperandSteps(contracts.OpDataTableOptions, len(args), true)
	for _, step := range steps {
		if step.Index >= len(names) {
			continue
		}
		ref, ok := syntax.Parse(syntax.NewArena(), syntax.TrimSpace(args[step.Index], s.syntax), s.names, s.syntax)
		if !ok || ref.Kind() != syntax.String {
			return DataTableOutcome{}
		}
		names[step.Index] = ref.Symbol()
	}
	if !s.states["$STATE:DT:"+names[0]] || !strings.EqualFold(names[1], "id") {
		return DataTableOutcome{}
	}
	defaults := make([]expr.ExprCertificate, 0, (len(args)-2)/2)
	wrongType := false
	for _, step := range steps {
		if step.Index < 2 || step.Role != contracts.OperandValue {
			continue
		}
		certificate, ok := s.certificate(args[step.Index], line, values)
		if !ok || !expr.CertifiesExpressionConstruction(certificate) {
			return DataTableOutcome{}
		}
		if wrongType {
			continue
		}
		kind, ok := expr.ZeroDivisionActualKind(certificate, certificate.Root)
		if !ok {
			return DataTableOutcome{}
		}
		if kind != value.IntegerValue {
			wrongType = true
			continue
		}
		defaults = append(defaults, certificate)
	}
	numeric := expr.ReplayOrderedNumericSequence(defaults)
	if numeric.Completion == expr.CompletionUnknown {
		return DataTableOutcome{}
	}
	result := DataTableOutcome{Completion: numeric.Completion}
	if len(numeric.Writes) != 0 {
		result.Writes = make(map[string]int, len(numeric.Writes))
		for name, next := range numeric.Writes {
			if !next.Constant() || next.Kind != value.IntegerValue {
				return DataTableOutcome{}
			}
			result.Writes[name] = next.Min
		}
	}
	switch numeric.Failure.Kind {
	case expr.OrderedZeroDivisor:
		result.Failure = DTZeroDivisor
	case expr.OrderedDivisionOverflow:
		result.Failure = DTOverflow
	case expr.OrderedArrayBounds:
		result.Failure = DTArrayBounds
	case expr.OrderedNumericDomain:
		result.Failure = DTNumericDomain
	}
	if result.Completion == expr.CompletionFailed && result.Failure == DTNoFailure {
		return DataTableOutcome{}
	}
	if result.Completion == expr.CompletionNormal && wrongType {
		result.Completion, result.Failure = expr.CompletionFailed, DTWrongType
	}
	return result
}

func DataTableOptionsArguments(args []string, options SyntaxPolicy) bool {
	if len(args) < 4 || len(args)%2 != 0 {
		return false
	}
	steps, _ := contracts.OperandSteps(contracts.OpDataTableOptions, len(args), true)
	for _, step := range steps {
		if step.Role == contracts.OperandMetadata && !strings.EqualFold(syntax.TrimSpace(args[step.Index], options), "DEFAULT") {
			return false
		}
	}
	return true
}

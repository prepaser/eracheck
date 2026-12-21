package engine

import (
	"strings"
	"testing"

	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	contracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"

	"crypto/sha256"
	"encoding/hex"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestCompileSummarySourceAssignments(t *testing.T) {
	expressions := newSummaryExpressionCache()
	for _, test := range []struct {
		source   string
		operator string
		kind     summarySourceTargetKind
		valid    bool
	}{
		{"ARG = 1", "=", summarySourceWholeTarget, true},
		{"ARG += NEXT(1)", "+=", summarySourceWholeTarget, true},
		{"VALUES:1 -= 1", "-=", summarySourceElementTarget, true},
		{"VALUES:1 <<= 1", "<<=", summarySourceElementTarget, true},
		{"VALUES:INDEX = 1", "=", summarySourceWholeTarget, true},
		{`TEXT '= "A=B"`, "'=", summarySourceWholeTarget, true},
		{"VALUES:1++", "++", summarySourceElementTarget, true},
		{"++VALUES:INDEX", "++", summarySourceWholeTarget, true},
		{`TEXT = "A=B"`, "=", summarySourceWholeTarget, true},
		{"ARG =", "=", summarySourceWholeTarget, false},
	} {
		op := compileSummarySourceOperation(graph.Node{Source: test.source}, expressions)
		if op.kind != summarySourceAssignmentOperation || op.assignment.operator != test.operator ||
			op.assignment.target.kind != test.kind || op.assignment.valid != test.valid ||
			op.summaryOperation().assignment.valid != test.valid {
			t.Errorf("%q = %#v", test.source, op)
		}
	}
	if op := compileSummarySourceOperation(graph.Node{Source: "IF ARG == 1"}, expressions); op.kind != summarySourceCommandOperation {
		t.Fatalf("comparison parsed as assignment: %#v", op)
	}
}

func TestCompileSummarySourceOperandsAndMutationTargets(t *testing.T) {
	expressions := newSummaryExpressionCache()
	op := compileSummarySourceOperation(graph.Node{Source: "SPLIT TEXT, WRAP(1, 2), OUT, VALUES:1"}, expressions)
	if len(op.operands) != 4 || !op.operands[1].valid || len(op.mutations) != 2 ||
		op.mutations[0].kind != summarySourceWholeTarget || op.mutations[1].kind != summarySourceElementTarget {
		t.Fatalf("nested operands = %#v", op)
	}
	if op := compileSummarySourceOperation(graph.Node{Source: "VARSET VALUES:INDEX, 1"}, expressions); len(op.mutations) != 1 ||
		op.mutations[0].kind != summarySourceWholeTarget {
		t.Fatalf("dynamic mutation target = %#v", op)
	}
	testSummarySourceMutationTargets(t, expressions)
}

func testSummarySourceMutationTargets(t *testing.T, expressions *summaryExpressionCache) {
	t.Helper()
	for command, contract := range contracts.VerifierContracts {
		if len(contract.MutationTargets) == 0 {
			continue
		}
		testSummarySourceMutationTarget(t, expressions, command, contract.MutationTargets)
	}
}

func testSummarySourceMutationTarget(t *testing.T, expressions *summaryExpressionCache, command string, indexes []int) {
	t.Helper()
	op := compileSummarySourceOperation(graph.Node{Source: summarySourceMutationSource(command, indexes[len(indexes)-1])}, expressions)
	if len(op.mutations) != len(indexes) {
		t.Fatalf("%s mutations = %#v", command, op)
	}
	for _, target := range op.mutations {
		if target.kind == summarySourceUnknownTarget {
			t.Fatalf("%s lost generated mutation target: %#v", command, op)
		}
	}
}

func summarySourceMutationSource(command string, last int) string {
	if contract, ok := verifierCommandMetadata(command); ok {
		last = max(last, contract.MinArity-1)
	}
	arguments := make([]string, last+1)
	for i := range arguments {
		arguments[i] = "OUT"
		if i%2 != 0 {
			arguments[i] = "VALUES:1"
		}
	}
	return command + " " + strings.Join(arguments, ", ")
}

type summarySourceParity struct {
	calls, effects, unknown, writes bool
	mutations                       []bool
}

func compareSummarySourceProgramForTest(
	program summaryProgram,
	function SummaryFunction,
	states map[string]summaryState,
	expressions *summaryExpressionCache,
) summarySourceParity {
	globals := summaryGlobalDeclarations(function.GlobalDeclarations)
	locals := make(map[string]bool, len(function.Parameters))
	for _, parameter := range function.Parameters {
		locals[key(parameter)] = true
	}
	parity := summarySourceParity{
		calls: true, effects: true, unknown: true, writes: true,
		mutations: make([]bool, len(program.operations)),
	}
	typedCalls := map[int][]SummaryCall{}
	var effects, unknown uint64
	var writes uint8
	for at, operation := range program.operations {
		source := compileSummarySourceOperation(function.CFG.Nodes[at], expressions)
		typed := source.summaryOperationForTest()
		typedEffects, typedUnknown, typedWrites := summaryOperationEffects(typed)
		visitor := summaryCallVisitor{states: states, globals: globals, locals: locals, profile: value2.EngineCommon}
		visitor.operation(typed, source.expressionOperandsForTest())
		calls, unknownCall := visitor.calls, visitor.unknown
		if unknownCall {
			typedUnknown |= summaryUnknownEffects
			typedWrites |= summaryUnknownAllWrites
		}
		if len(calls) != 0 {
			typedCalls[at] = calls
		}
		parity.effects = parity.effects && operation.effects == typedEffects
		parity.unknown = parity.unknown && operation.unknown == typedUnknown
		parity.writes = parity.writes && operation.writes == typedWrites
		parity.mutations[at] = sameSummaryMutationWordsForTest(
			program.operationMutations(operation), source.refMutationsForTest(function.Parameters, function.RefParameters),
		)
		effects |= typedEffects
		unknown |= typedUnknown
		writes |= typedWrites
	}
	parity.calls = sameSummaryCalls(program.calls, typedCalls)
	parity.effects = parity.effects && program.effects == effects
	parity.unknown = parity.unknown && program.unknown == unknown
	parity.writes = parity.writes && program.writes == writes
	return parity
}

func (op summarySourceOperation) summaryOperationForTest() summaryOperation {
	result := summaryOperation{command: op.command, target: op.target}
	if op.kind == summarySourceAssignmentOperation {
		result.assignment = summaryAssignmentOp{
			target: op.assignment.target.expression, value: op.assignment.value, valid: true,
		}
	}
	return result
}

func (op summarySourceOperation) expressionOperandsForTest() []summaryExprRef {
	operands := make([]summaryExprRef, len(op.operands))
	for i, operand := range op.operands {
		operands[i] = operand.expression
	}
	return operands
}

func (op summarySourceOperation) refMutationsForTest(parameters []string, refs []bool) []uint64 {
	if op.kind == summarySourceAssignmentOperation {
		return nil
	}
	bits := summaryMutationBitsForTest{parameters: parameters, refs: refs}
	for _, target := range op.mutations {
		if !target.expression.valid() {
			bits.markAll()
			continue
		}
		bits.mark(target.expression.symbol())
	}
	return bits.words()
}

type summaryMutationBitsForTest struct {
	parameters []string
	refs       []bool
	values     []uint64
}

func (b *summaryMutationBitsForTest) mark(name string) {
	index := summaryParameterIndex(b.parameters, name)
	if index >= 0 && index < len(b.refs) && b.refs[index] {
		b.set(index)
	}
}

func (b *summaryMutationBitsForTest) markAll() {
	for index := range b.parameters {
		if index < len(b.refs) && b.refs[index] {
			b.set(index)
		}
	}
}

func (b *summaryMutationBitsForTest) set(index int) {
	if b.values == nil {
		b.values = make([]uint64, (len(b.parameters)+63)/64)
	}
	b.values[index/64] |= uint64(1) << uint(index%64)
}

func (b *summaryMutationBitsForTest) words() []uint64 {
	for len(b.values) > 0 && b.values[len(b.values)-1] == 0 {
		b.values = b.values[:len(b.values)-1]
	}
	return b.values
}

func sameSummaryMutationWordsForTest(left, right []uint64) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func TestCompileSummarySourceCalls(t *testing.T) {
	expressions := newSummaryExpressionCache()
	static := compileSummarySourceOperation(graph.Node{Source: "TRYCJUMP CALLEE, WRAP(1, 2)"}, expressions)
	if !static.call.present || !static.call.exact || static.call.target != "CALLEE" ||
		!static.call.optional || !static.call.tail || len(static.operands) != 2 {
		t.Fatalf("static call = %#v", static)
	}
	exact := compileSummarySourceOperation(graph.Node{
		Source: `CALLFORM %"STOP"%`, Target: "STOP", DynamicTarget: true,
		FormTarget: literalFormBindingForTest(`%"STOP"%`, "STOP"),
	}, expressions)
	if !exact.call.present || !exact.call.exact || exact.call.target != "STOP" {
		t.Fatalf("exact FORM call = %#v", exact)
	}
	literal := compileSummarySourceOperation(graph.Node{Source: "CALLFORM set,X"}, expressions)
	if !literal.call.present || !literal.call.exact || literal.call.target != "SET" {
		t.Fatalf("literal FORM call = %#v", literal)
	}
	unresolved := compileSummarySourceOperation(graph.Node{Source: "CALLFORM %TARGET%"}, expressions)
	if !unresolved.call.present || unresolved.call.exact || unresolved.call.target != "" {
		t.Fatalf("unresolved FORM call = %#v", unresolved)
	}
}

func TestCompileSummaryProgramSourceParity(t *testing.T) {
	expressions := newSummaryExpressionCache()
	function := SummaryFunction{
		Name: "MAIN", Parameters: []string{"OUT", "VALUES"}, RefParameters: []bool{true, true},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "OUT = 1"},
			{Source: "VARSET OUT, 1"},
			{Source: `CALLFORM %"CALLEE"%`, Target: "CALLEE", DynamicTarget: true,
				FormTarget: literalFormBindingForTest(`%"CALLEE"%`, "CALLEE")},
		}},
	}
	program := compileSummaryProgram(function, map[string]summaryState{"CALLEE": {}}, expressions)
	parity := compareSummarySourceProgramForTest(program, function, map[string]summaryState{"CALLEE": {}}, expressions)
	if !parity.calls || !parity.effects || !parity.unknown || !parity.writes {
		t.Fatalf("source parity = %#v", parity)
	}
	if program.effects != summaryEffectEngine || program.unknown != 0 || program.writes != 0 ||
		len(program.calls[2]) != 1 || program.calls[2][0].Target != "CALLEE" {
		t.Fatalf("operation facts = %#v", program)
	}
	if got := program.operationMutations(program.operations[1]); len(got) != 1 || got[0] != 1 {
		t.Fatalf("operation REF mutations = %#v", got)
	}
	for at, equal := range parity.mutations {
		if !equal {
			t.Fatalf("operation %d mutation parity = %#v", at, parity)
		}
	}
}

func TestCompileSummaryProgramTracksSplitRefMutations(t *testing.T) {
	function := SummaryFunction{
		Parameters: []string{"OUT", "VALUES"}, RefParameters: []bool{true, true},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "SPLIT TEXT, WRAP(1, 2), OUT, VALUES:1"}}},
	}
	expressions := newSummaryExpressionCache()
	program := compileSummaryProgram(function, nil, expressions)
	if got := program.operationMutations(program.operations[0]); len(got) != 1 || got[0] != 3 {
		t.Fatalf("typed SPLIT mutations = %#v", got)
	}
}

func literalFormBindingForTest(source, target string) *evidence.FormTargetBinding {
	policy := defaultNamePolicy()
	fingerprint := sha256.Sum256([]byte(source + "\x00" + target))
	return evidence.BindFormTarget(
		func(namespace, profile uint8, candidateSource, candidateTarget, revision string) bool {
			return namespace == uint8(policy2.NameFunctions) && profile == uint8(value2.EngineCommon) && revision == policy.Revision() && candidateSource == source && candidateTarget == target
		},
		func() bool { return false },
		func([32]byte, string, int) bool { return true },
		func() [32]byte { return fingerprint },
		func(identity [32]byte, node int, functionID, boundSource string) evidence.FormTargetProof {
			if boundSource != "CALLFORM "+source {
				return evidence.FormTargetProof{}
			}
			proof, _ := evidence.IssueFormTargetProof(evidence.FormTargetProofInput{Source: source, Target: target, Namespace: uint8(policy2.NameFunctions), Profile: uint8(value2.EngineCommon), SourceSHA256: hex.EncodeToString(identity[:]), Node: node, FunctionID: functionID, Fingerprint: hex.EncodeToString(fingerprint[:])})
			return proof
		},
	)
}

func TestSummarySourceOperandPartsFormattedStrings(t *testing.T) {
	for _, test := range []struct {
		source string
		want   []string
	}{
		{`@"{STRLEN("a,b")}", 3`, []string{`@"{STRLEN("a,b")}"`, ` 3`}},
		{`@"%TEXTR("a,b/c")%",`, []string{`@"%TEXTR("a,b/c")%"`, ""}},
		{"", []string{""}},
	} {
		got := summarySourceOperandParts(test.source)
		if len(got) != len(test.want) {
			t.Fatalf("%q: got %q want %q", test.source, got, test.want)
		}
		for i := range got {
			if got[i] != test.want[i] {
				t.Errorf("%q: got %q want %q", test.source, got, test.want)
				break
			}
		}
	}
}

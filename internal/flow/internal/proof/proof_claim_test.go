package proof

import (
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"strconv"
	"strings"
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	proofcontracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

const (
	testArrayA0            = "$ARRAY:A:0"
	testDataTableItemState = "$STATE:DT:item"
	testSummaryFact        = "$SUMMARY:F"
	testResourceRelease    = "resource-release"
	testPrintNo            = "PRINTL no"
	testPrintYes           = "PRINTL yes"
)

type proofSummaryAuthority struct {
	entries map[string]pksummary.SummaryCallCapability
}

func (a proofSummaryAuthority) LookupSummary(name string) (pksummary.SummaryCallCapability, bool) {
	value, ok := a.entries[strings.ToUpper(name)]
	return value, ok
}

func (a proofSummaryAuthority) LookupSummaryEntry(name string) (pksummary.SummaryCallCapability, bool) {
	return a.LookupSummary(name)
}

type proofSummaryStateView struct {
	values    abstractEnv
	authority proofSummaryAuthority
}

func (proofSummaryStateView) IdentifierPolicy() pkpolicy.NamePolicy {
	return mapStateView{}.IdentifierPolicy()
}

func (v proofSummaryStateView) LookupFact(key flowstate.FactKey) (flowvalue.Value, bool) {
	return floweval.MapStateAccess(v.values).LookupFact(key)
}

func (v proofSummaryStateView) RangeFacts(yield func(flowstate.FactKey, flowvalue.Value) bool) {
	floweval.MapStateAccess(v.values).RangeFacts(yield)
}

func (v proofSummaryStateView) LookupSummary(name string) (pksummary.SummaryCallCapability, bool) {
	return v.authority.LookupSummary(name)
}

func (v proofSummaryStateView) LookupSummaryEntry(name string) (pksummary.SummaryCallCapability, bool) {
	return v.authority.LookupSummaryEntry(name)
}

func testReturnAuthority(t *testing.T, name string, params []string, source string, value abstractValue) *proofSummaryAuthority {
	t.Helper()
	declarations := make([]string, len(params))
	for index, param := range params {
		declarations[index] = "#DIM " + param
	}
	function := pksummary.SummaryFunction{
		ReturnDirective: "#FUNCTION",
		Name:            name, Header: "@" + name + "(" + strings.Join(params, ",") + ")", Parameters: params,
		RefParameters: make([]bool, len(params)), Declarations: declarations, RequestCapability: true,
		CFG:          graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF " + source}}},
		ClaimEffects: pksummary.SummaryEffectEngine, ClaimReturn: flowcertificate.KernelProofValue(value), ClaimMayReturn: true, ClaimPure: true,
	}
	function.DefinitionIdentity = "MAIN.ERB:1"
	for index, text := range append(declarations, "RETURNF "+source) {
		digest := sha256.Sum256([]byte(text))
		function.SourceLines = append(function.SourceLines, proofsource.FunctionLine{
			Index: index, Identity: "MAIN.ERB:" + strconv.Itoa(index+2), EndLine: index + 2, Source: text,
			SHA256: hex.EncodeToString(digest[:]), Active: true,
		})
	}
	function.SourceLineCount = len(function.SourceLines)
	function.DefinitionEndLine = function.SourceLineCount + 1
	if !value.Tracked() {
		function.ClaimExpression = source
		function.ClaimDependencies = []uint64{(uint64(1) << uint(len(params))) - 1}
	}
	capability := pksummary.VerifySummaryClaims([]pksummary.SummaryFunction{function}, nil)[name].Capability
	if capability == nil || !capability.Valid() {
		t.Fatal("invalid summary authority fixture")
	}
	return &proofSummaryAuthority{entries: map[string]pksummary.SummaryCallCapability{
		strings.ToUpper(name): {Capability: capability, Revision: capability.SourceRevision()},
	}}
}

func testSummaryAuthorities(values ...*proofSummaryAuthority) proofSummaryAuthority {
	entries := map[string]pksummary.SummaryCallCapability{}
	for _, value := range values {
		if value == nil {
			continue
		}
		for name, capability := range value.entries {
			entries[name] = capability
		}
	}
	return proofSummaryAuthority{entries: entries}
}

func testProofNode(raw string) flowcfg.Node {
	return testProofNodeAt(flowir.Location{File: "test.erb", Line: 1}, raw)
}

func testProofNodeAt(at flowir.Location, raw string) flowcfg.Node {
	path := at.File
	if path == "" {
		path = "test.erb"
	}
	line := at.Line
	if line == 0 {
		line = 1
	}
	builder := model.NewIRBuilder([]string{raw})
	parsed := model.ParseStatement(raw)
	text := builder.OwnedText(parsed.Text)
	record := model.StatementRecord{
		Kind: parsed.Kind, Location: model.SourceLocation{File: 1, Line: uint32(line), Column: 1},
		Text: text, Command: builder.Intern(parsed.Command), Name: builder.Intern(parsed.Name),
		Target: builder.Intern(parsed.Target), First: builder.Intern(parsed.First), FirstKind: parsed.FirstKind,
		TokenCount: parsed.TokenCount, OperandStart: parsed.OperandStart, OperandLen: uint32(len(parsed.Operands)),
	}
	if parsed.Operands != "" {
		operands := make([]model.OperandID, 0, 2)
		for _, source := range flowir.SplitArguments(parsed.Operands) {
			operands = append(operands, builder.AddOperand(builder.OwnedText(source)))
		}
		detail := model.StatementDetail{Operands: builder.AddOperandRange(operands)}
		if parsed.Command == "IF" || parsed.Command == "ELSEIF" || parsed.Command == "WHILE" ||
			parsed.Command == "REPEAT" || parsed.Command == "SIF" || parsed.Command == "RETURNF" ||
			parsed.Command == "SELECTCASE" {
			detail.Expression = detail.Operands.Start
		}
		if parsed.Command == "CASE" {
			raw := strings.TrimSpace(parsed.Operands)
			left, right, ranged := model.SplitCaseRange(raw)
			values := []string{raw}
			if ranged {
				values = []string{left, right}
			}
			caseOperands := make([]model.OperandID, 0, len(values))
			for _, value := range values {
				caseOperands = append(caseOperands, builder.AddOperand(builder.OwnedText(strings.TrimSpace(value))))
			}
			detail.Cases = builder.AddCaseClauseRange([]model.CaseClauseRecord{{
				Text: builder.OwnedText(raw), Values: builder.AddOperandRange(caseOperands),
			}})
		}
		record.Detail = builder.AddStatementDetail(detail)
	}
	statement := builder.AddStatement(record)
	source := model.SourceFile{
		ID: 1, Path: path, Text: raw, IR: builder.Reader(),
		Lines: []model.SourceLine{{Line: uint32(line), EndLine: uint32(line), Statement: statement, TextRef: text, Analyze: true}},
	}
	flow := model.NewFlowFile(source, []model.FlowLine{model.FlowLine(statement)})
	irSource := flowir.Source{
		Path: path, Model: flowir.NewModelStatementView(builder.Reader(), []model.SourceFile{source}), Flow: flow,
	}
	node := flowcfg.Node{Source: &irSource, SourceIndex: 0, CommandName: parsed.Command, StatementKind: parsed.Kind, ConditionTrue: -1, Scratch: &flowcfg.Frame{}}
	node.Evaluated = node.Scratch.EvaluatedOperands(flowcfg.CfgNodeIR(node), false)
	return node
}

func parsedProofOperand(source string) flowir.OperandIR {
	return flowir.NewOperandIRIn(flowir.NewExprArena(), source)
}

func verifyTestCertificate(certificate flowcertificate.Certificate) (flowvalue.Value, bool) {
	value, ok, _ := verifyProofCertificateWithFailure(certificate)
	return value, ok
}

func proofMetric(result flowreport.Result, name string) uint64 {
	for _, metric := range flowreport.AnalysisMetrics(result) {
		if metric.Name == name {
			return metric.Value
		}
	}
	return 0
}

func replayTestBinary(op string, left, right abstractValue) abstractValue {
	return flowcertificate.AbstractValueFromKernel(pkvalue.Binary(
		op, flowcertificate.KernelProofValue(left), flowcertificate.KernelProofValue(right),
	))
}

func replayTestResourceResult(effect, transfer string, current abstractValue) abstractValue {
	return flowcertificate.AbstractValueFromKernel(pkvalue.ResourceResult(
		effect, transfer, flowcertificate.KernelProofValue(current),
	))
}

func proofRangeClaim(value abstractValue, limit int) proofClaim {
	index, evaluation := newOperandIR("X"), newOperandIR("A:X")
	declarations := testArrayDeclarationSource("A", limit)
	arrayEvidence, _ := declarations.Lookup("A")
	return proofClaim{
		kind: flowreport.ProofOutOfBounds, value: value, limit: limit,
		expression:       flowir.ExprRef{Arena: index.arena, ID: index.expression},
		evaluation:       flowir.ExprRef{Arena: evaluation.arena, ID: evaluation.expression},
		evaluationSource: evaluation.source(), arrayName: "A", dimension: 0,
		arrayEvidence: arrayEvidence, state: mapStateView{values: abstractEnv{"X": value}},
	}
}

func proofReachableEdges(edges []flowgraph.EdgeSet) []bool {
	reachable := make([]bool, len(edges))
	if len(edges) == 0 {
		return reachable
	}
	work := []int{0}
	for len(work) > 0 {
		at := work[len(work)-1]
		work = work[:len(work)-1]
		if at < 0 || at >= len(edges) || reachable[at] {
			continue
		}
		reachable[at] = true
		for index := 0; index < edges[at].Len(); index++ {
			work = append(work, edges[at].At(index))
		}
	}
	return reachable
}

func proofOracleContains(want, got abstractValue) bool {
	if !want.Tracked() || !got.Tracked() {
		return true
	}
	if want.Kind != got.Kind {
		return false
	}
	if want.Kind == flowvalue.StringValue {
		return want.Text == got.Text
	}
	return want.Min <= got.Min && want.Max >= got.Max
}

func hasProofDiagnostic(result flowreport.Result, code string, line int) bool {
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == code && diagnostic.Line == line {
			return true
		}
	}
	return false
}

func TestRuntimeFailureRequiresAuthenticatedReachability(t *testing.T) {
	node := testProofNode("PRINTV 1 / D")
	for _, reachable := range []bool{false, true} {
		result := &WorkResult{}
		checked := false
		context := abstractCheckContext{
			result:          result,
			verifyReachable: func(at int) bool { checked = true; return at == 0 && reachable },
		}
		context.CheckAbstractExpressionFailures(0, node, mapStateView{values: abstractEnv{"D": constant(0)}})
		if !checked || hasProofDiagnostic(result.Result, "ERA146", 1) != reachable {
			t.Fatalf("reachable=%v checked=%v diagnostics=%#v", reachable, checked, result.Diagnostics)
		}
	}
}

func TestProofClaimVerification(t *testing.T) {
	zero := parsedProofOperand("1 / X")
	nonzero := parsedProofOperand("1 / X")
	expression := func(source string) flowir.ExprRef {
		operand := newOperandIR(source)
		return flowir.ExprRef{Arena: operand.arena, ID: operand.expression}
	}
	rangeClaim := func(value abstractValue, limit int) proofClaim {
		index, evaluation := newOperandIR("X"), newOperandIR("A:X")
		declarations := testArrayDeclarationSource("A", limit)
		arrayEvidence, _ := declarations.Lookup("A")
		return proofClaim{
			kind: flowreport.ProofOutOfBounds, value: value, limit: limit,
			expression:       flowir.ExprRef{Arena: index.arena, ID: index.expression},
			evaluation:       flowir.ExprRef{Arena: evaluation.arena, ID: evaluation.expression},
			evaluationSource: evaluation.source(),
			arrayName:        "A", dimension: 0,
			arrayEvidence: arrayEvidence,
			state:         mapStateView{values: abstractEnv{"X": value}},
		}
	}
	unreachableCFG := ProofCFGCertificate{Nodes: []flowcfg.Node{
		testProofNode("RETURN"),
		testProofNode("PRINTL unreachable"),
	}}
	tests := []struct {
		name  string
		claim proofClaim
		valid bool
	}{
		{"true condition", proofClaim{
			kind: flowreport.ProofCondition, value: constant(1), truth: true,
			expression: expression("X"), expressionSource: "X", state: mapStateView{values: abstractEnv{"X": constant(1)}},
		}, true},
		{"mutated condition", proofClaim{
			kind: flowreport.ProofCondition, value: constant(0), truth: true,
			expression: expression("X"), expressionSource: "X", state: mapStateView{values: abstractEnv{"X": constant(0)}},
		}, false},
		{"forged condition source", proofClaim{
			kind: flowreport.ProofCondition, value: constant(1), truth: true,
			expression: expression("X"), expressionSource: "Y", state: mapStateView{values: abstractEnv{"X": constant(1)}},
		}, false},
		{"unreachable", proofClaim{kind: flowreport.ProofUnreachable, cfg: unreachableCFG, index: 1}, true},
		{"reachable", proofClaim{kind: flowreport.ProofUnreachable, cfg: unreachableCFG, index: 0}, false},
		{"zero divisor", proofClaim{
			kind: flowreport.ProofZeroDivisor, operands: []flowir.OperandIR{zero},
			state: mapStateView{values: abstractEnv{"X": constant(0)}},
		}, true},
		{"nonzero divisor", proofClaim{
			kind: flowreport.ProofZeroDivisor, operands: []flowir.OperandIR{nonzero},
			state: mapStateView{values: abstractEnv{"X": constant(1)}},
		}, false},
		{"negative range", rangeClaim(interval(-3, -1), 2), true},
		{"mixed range", rangeClaim(interval(-1, 1), 2), false},
		{"high range", rangeClaim(interval(2, 4), 2), true},
		{"invalid character", proofClaim{
			kind: flowreport.ProofCharacterFailure, value: constant(3), limit: 3,
			expression: expression("X"), expressionSource: "X",
			state: mapStateView{values: abstractEnv{"X": constant(3), "CHARANUM": constant(3)}},
		}, true},
		{"valid character", proofClaim{
			kind: flowreport.ProofCharacterFailure, value: constant(2), limit: 3,
			expression: expression("X"), expressionSource: "X",
			state: mapStateView{values: abstractEnv{"X": constant(2), "CHARANUM": constant(3)}},
		}, false},
		{"invalid named range", proofClaim{
			kind: flowreport.ProofNamedRangeFailure, value: constant(-1), second: constant(2), limit: 4,
			expression: expression("S"), secondExpression: expression("E"),
			evaluation: expression(`VARSETEX("N", 0, 0, S, E)`), evaluationSource: `VARSETEX("N", 0, 0, S, E)`,
			state: mapStateView{values: abstractEnv{"S": constant(-1), "E": constant(2), flowvalue.AbstractEmueraEMProfileFact: constant(1)}}, summaryDeclarations: namedRangeSummaryDeclarations(),
		}, true},
		{"valid named range", proofClaim{
			kind: flowreport.ProofNamedRangeFailure, value: constant(1), second: constant(2), limit: 4,
			expression: expression("S"), secondExpression: expression("E"),
			evaluation: expression(`VARSETEX("N", 0, 0, S, E)`), evaluationSource: `VARSETEX("N", 0, 0, S, E)`,
			state: mapStateView{values: abstractEnv{"S": constant(1), "E": constant(2), flowvalue.AbstractEmueraEMProfileFact: constant(1)}}, summaryDeclarations: namedRangeSummaryDeclarations(),
		}, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := verifyProofClaim(test.claim); got != test.valid {
				t.Fatalf("verifyProofClaim() = %v, want %v", got, test.valid)
			}
		})
	}
	missingDeclaration := rangeClaim(interval(2, 4), 2)
	missingDeclaration.arrayEvidence = proofsource.ArrayDeclarationWitness{}
	if valid, failure := verifyProofClaimWithFailure(missingDeclaration); valid || failure.reason != "array-declaration-unverified" {
		t.Fatalf("missing array declaration accepted: %v %+v", valid, failure)
	}
}

func TestInvalidProofClaimIsSuppressed(t *testing.T) {
	var metrics flowreport.Metrics
	result := WorkResult{Metrics: &metrics}
	AddProofClaim(&result, flowir.Location{}, proofClaim{
		kind: flowreport.ProofZeroDivisor, operands: []flowir.OperandIR{parsedProofOperand("1 / 1")},
		severity: flowreport.Error, code: "ERA146", message: "invalid",
	})
	claims := metrics.ProofClaims[flowreport.ProofZeroDivisor]
	if len(result.Diagnostics) != 0 || proofMetric(result.Public(), "proof-rejected/op") != 1 || claims.Candidates != 1 ||
		claims.Emitted != 0 || claims.Suppressed[flowreport.ProofSuppressedVerification] != 1 {
		t.Fatalf("invalid claim result = %+v, metrics = %+v", result, metrics)
	}
}

func TestProofClaimFailureCarriesVerifiedValues(t *testing.T) {
	operand := newOperandIR("X")
	valid, failure := verifyProofClaimWithFailure(proofClaim{
		kind: flowreport.ProofCondition, value: constant(1), truth: true,
		expression: flowir.ExprRef{Arena: operand.arena, ID: operand.expression}, expressionSource: "X",
		state: mapStateView{values: abstractEnv{"X": constant(0)}},
	})
	if valid || failure.stage != "final" || failure.reason != "value-mismatch" ||
		!failure.hasExpected || !failure.hasActual || failure.expected.Min != 1 || failure.actual.Min != 0 {
		t.Fatalf("proof failure = %+v", failure)
	}
}

func TestInvalidProofClaimPanicsInStrictMode(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("invalid strict proof claim did not panic")
		}
	}()
	result := WorkResult{strictProofs: true}
	AddProofClaim(&result, flowir.Location{}, proofClaim{
		kind: flowreport.ProofZeroDivisor, operands: []flowir.OperandIR{parsedProofOperand("1 / 1")},
		severity: flowreport.Error, code: "ERA146", message: "invalid",
	})
}

func TestProofCertificateRejectsMutatedOperation(t *testing.T) {
	operand := newOperandIR("X + 1")
	certificate := floweval.BuildProofCertificate(
		flowir.ExprRef{Arena: operand.arena, ID: operand.expression},
		mapStateView{values: abstractEnv{"X": constant(2)}},
	)
	value, ok := verifyTestCertificate(certificate)
	if !ok || !flowvalue.SameProofValue(value, constant(3)) {
		t.Fatalf("original certificate = %#v, %v", value, ok)
	}
	certificate.Nodes[certificate.Root].Symbol = "-"
	if value, ok := verifyTestCertificate(certificate); !ok ||
		flowvalue.SameProofValue(value, constant(3)) {
		t.Fatal("mutated certificate preserved the claimed result")
	}
}

func TestProofCertificateAuthenticatesFactLeaves(t *testing.T) {
	operand := newOperandIR("X")
	build := func() flowcertificate.Certificate {
		return floweval.BuildProofCertificate(
			flowir.ExprRef{Arena: operand.arena, ID: operand.expression},
			mapStateView{values: abstractEnv{"X": constant(2)}},
		)
	}
	tests := []struct {
		name   string
		mutate func(*flowcertificate.ProofCertificateNode)
	}{
		{"key", func(node *flowcertificate.ProofCertificateNode) { node.Symbol = "Y" }},
		{"value", func(node *flowcertificate.ProofCertificateNode) { node.Value = constant(3) }},
		{"provenance", func(node *flowcertificate.ProofCertificateNode) {
			node.Provenance = flowcertificate.ProofProvenanceBuiltin
		}},
		{"presence", func(node *flowcertificate.ProofCertificateNode) { node.Present = false }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			certificate := build()
			test.mutate(&certificate.Nodes[certificate.Root])
			if _, ok := verifyTestCertificate(certificate); ok {
				t.Fatal("mutated fact leaf was accepted")
			}
		})
	}
}

func TestProofCFGReconstructsNonReturningEdges(t *testing.T) {
	at := flowir.Location{File: "MAIN.ERB", Line: 1}
	next := flowir.Location{File: "MAIN.ERB", Line: 2}
	nodes := []flowcfg.Node{
		testProofNodeAt(at, "CALL STOP"),
		testProofNodeAt(next, "PRINTL unreachable"),
	}
	certificate := ProofCFGCertificate{
		Nodes: nodes,
		effects: map[string]flowcall.Summary{
			"STOP": {},
		},
		nonReturningTargets: map[string]bool{"STOP": true},
		invocations: map[flowir.Location][]flowcall.SummaryInvocation{
			at: {{Target: "STOP"}},
		},
	}
	if reachable := verifyProofCFG(certificate); len(reachable) < 2 || reachable[1] {
		t.Fatalf("non-returning reachability = %v", reachable)
	}
	certificate.invocations[at][0].Optional = true
	certificate.Nodes[0] = testProofNodeAt(at, "TRYCALL STOP")
	if reachable := verifyProofCFG(certificate); len(reachable) < 2 || !reachable[1] {
		t.Fatalf("optional-call reachability = %v", reachable)
	}
}

func TestProofCertificateRejectsCycle(t *testing.T) {
	operand := newOperandIR("!X")
	certificate := flowcertificate.KernelProofCertificate(floweval.BuildProofCertificate(
		flowir.ExprRef{Arena: operand.arena, ID: operand.expression},
		mapStateView{values: abstractEnv{"X": constant(0)}},
	))
	certificate.Nodes[certificate.Root].Left = certificate.Root
	if _, ok := pkexpr.Verify(certificate); ok {
		t.Fatal("cyclic certificate was accepted")
	}
}

func TestProofCertificateAuthenticatesSourceExpression(t *testing.T) {
	operand := newOperandIR(`EXISTFUNCTION("TOUCH") != 0`)
	state := mapStateView{values: abstractEnv{"$EXISTFUNCTION:TOUCH": constant(1), flowvalue.AbstractEmueraEMProfileFact: constant(1)}}
	certificate := flowcertificate.KernelProofCertificate(floweval.BuildProofCertificate(
		flowir.ExprRef{Arena: operand.arena, ID: operand.expression}, state,
	))
	if !pkexpr.VerifySourceExpression(operand.source(), certificate) {
		t.Fatal("source expression did not match its certificate")
	}
	value, ok := pkexpr.Verify(certificate)
	if !ok || !value.Constant() || value.Min != 1 {
		t.Fatalf("verified value = %#v, %t", value, ok)
	}
}

func TestProofCertificateVerifiesBoundOperandSource(t *testing.T) {
	operand := newOperandIR("1 / X")
	certificate := floweval.BuildSourceProofCertificate(
		flowir.ExprRef{Arena: operand.arena, ID: operand.expression},
		mapStateView{values: abstractEnv{"X": constant(0)}}, operand.source(),
	)
	if value, ok := verifyTestCertificate(certificate); ok || !flowvalue.SameProofValue(value, unknown()) {
		t.Fatalf("bound certificate = %#v, %t, source=%q", value, ok, operand.source())
	}
	if !flowcertificate.CertificateHasZeroDivision(certificate) {
		t.Fatal("source-bound failing expression lost its zero-divisor observation")
	}
	certificate.Source = "1 / Y"
	if flowcertificate.CertificateHasZeroDivision(certificate) {
		t.Fatal("mutated operand source certified a zero divisor")
	}
}

func TestProofCertificateAuthenticatesLiteralBooleanOperand(t *testing.T) {
	for source, want := range map[string]int{
		"TALENT:88 && 0":   0,
		"TALENT:85 || 153": 1,
	} {
		operand := newOperandIR(source)
		certificate := flowcertificate.KernelProofCertificate(floweval.BuildProofCertificate(
			flowir.ExprRef{Arena: operand.arena, ID: operand.expression}, mapStateView{},
		))
		if !pkexpr.VerifySourceExpression(source, certificate) {
			t.Fatalf("%q did not match its certificate", source)
		}
		got, ok := pkexpr.VerifyCondition(certificate)
		if !ok || got != want {
			t.Fatalf("VerifyCondition(%q) = %d, %t; want %d, true", source, got, ok, want)
		}
	}
}

func TestProofCertificateKeepsNestedArgumentSpans(t *testing.T) {
	operand := newOperandIR("F(G(1, 2), A:X)")
	state := proofSummaryStateView{
		values: abstractEnv{
			"$FUNC:F":   constant(7),
			"$FUNC:G":   constant(3),
			"X":         constant(0),
			testArrayA0: constant(5),
		},
		authority: testSummaryAuthorities(
			testReturnAuthority(t, "F", []string{"P", "Q"}, "7", constant(7)),
			testReturnAuthority(t, "G", []string{"P", "Q"}, "3", constant(3)),
		),
	}
	certificate := floweval.BuildProofCertificate(
		flowir.ExprRef{Arena: operand.arena, ID: operand.expression}, state,
	)
	value, ok := verifyTestCertificate(certificate)
	if !ok || !flowvalue.SameProofValue(value, constant(7)) {
		t.Fatalf("nested certificate = %#v, %v", value, ok)
	}
	kernel := flowcertificate.KernelProofCertificate(certificate)
	root := kernel.Nodes[kernel.Root]
	if root.Count != 2 {
		t.Fatalf("root args = %d", root.Count)
	}
	for _, child := range kernel.Args[int(root.First):int(root.First+root.Count)] {
		if child == 0 || int(child) >= len(kernel.Nodes) {
			t.Fatalf("invalid root child %d", child)
		}
	}
}

func TestProofCertificateReplaysResourceEvidence(t *testing.T) {
	for _, test := range []struct {
		source, fact string
	}{
		{`MAP_EXIST("item")`, "$STATE:MAP:item"},
		{`DT_EXIST("item")`, testDataTableItemState},
	} {
		operand := newOperandIR(test.source)
		certificate := floweval.BuildProofCertificate(
			flowir.ExprRef{Arena: operand.arena, ID: operand.expression},
			mapStateView{values: abstractEnv{test.fact: constant(0), flowvalue.AbstractEmueraEMProfileFact: constant(1)}},
		)
		value, ok := verifyTestCertificate(certificate)
		kernel := flowcertificate.KernelProofCertificate(certificate)
		if !ok || !flowvalue.SameProofValue(value, constant(0)) {
			t.Fatalf("resource certificate %s = %#v, %v; contract=%#v", test.source, value, ok, proofcontracts.VerifierContracts[kernel.Nodes[kernel.Root].Symbol])
		}
		evidence := kernel.Nodes[kernel.Root].Left
		kernel.Nodes[evidence].Value = pkvalue.Constant(1)
		if _, ok := pkexpr.Verify(kernel); ok {
			t.Fatalf("mutated %s resource transition was accepted", test.source)
		}
	}
}

func TestProofCertificateReplaysDataTableStateResults(t *testing.T) {
	for _, test := range []struct {
		name, source, resource string
		present                int
		want                   abstractValue
	}{
		{"clear absent", `DT_CLEAR("item")`, testDataTableItemState, 0, constant(-1)},
		{"clear present", `DT_CLEAR("item")`, testDataTableItemState, 1, constant(1)},
		{"cell absent", `DT_CELL_GET("item", 0, "field")`, testDataTableItemState, 0, constant(0)},
		{"string absent", `DT_CELL_GETS("item", 0, "field")`, testDataTableItemState, 0, stringConstant("")},
		{"sprite absent common", `SPRITEWIDTH("asset")`, "$STATE:SPRITE:ASSET", 0, constant(0)},
	} {
		t.Run(test.name, func(t *testing.T) {
			operand := newOperandIR(test.source)
			facts := abstractEnv{test.resource: constant(test.present)}
			if test.resource == testDataTableItemState {
				facts[flowvalue.AbstractEmueraEMProfileFact] = constant(1)
			}
			certificate := floweval.BuildProofCertificate(
				flowir.ExprRef{Arena: operand.arena, ID: operand.expression}, mapStateView{values: facts},
			)
			value, ok := verifyTestCertificate(certificate)
			if !ok || !flowvalue.SameProofValue(value, test.want) {
				t.Fatalf("DataTable certificate = %#v, %v; want %#v", value, ok, test.want)
			}
			kernel := flowcertificate.KernelProofCertificate(certificate)
			root := kernel.Nodes[kernel.Root]
			if root.Left == 0 || kernel.Nodes[root.Left].Symbol != test.resource {
				t.Fatalf("DataTable state evidence = %#v", root)
			}
		})
	}
}

func TestProofCertificateRejectsUnqualifiedDataTableStateResults(t *testing.T) {
	for _, test := range []struct {
		name, source string
		state        abstractEnv
	}{
		{
			name: "common profile", source: `DT_CLEAR("item")`,
			state: abstractEnv{testDataTableItemState: constant(0)},
		},
		{
			name: "dynamic argument", source: "DT_CLEAR(KEY)",
			state: abstractEnv{flowvalue.AbstractEmueraEMProfileFact: constant(1), testDataTableItemState: constant(0), "KEY": stringConstant("item")},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			operand := newOperandIR(test.source)
			certificate := floweval.BuildProofCertificate(flowir.ExprRef{Arena: operand.arena, ID: operand.expression}, mapStateView{values: test.state})
			if _, ok := verifyTestCertificate(certificate); ok {
				t.Fatalf("unqualified DataTable result was replayed: %#v", certificate)
			}
		})
	}
}

func TestProofCertificateReplaysSummarySubstitution(t *testing.T) {
	summaryOperand := newOperandIR("P + 1")
	call := newOperandIR("F(X)")
	summary := constant(0)
	summary.Expression = flowir.ExprRef{Arena: summaryOperand.arena, ID: summaryOperand.expression}
	summary.Dependencies = "P"
	state := proofSummaryStateView{
		values: abstractEnv{
			"X":             constant(2),
			testSummaryFact: summary,
		},
		authority: testSummaryAuthorities(testReturnAuthority(t, "F", []string{"P"}, "P + 1", unknown())),
	}
	certificate := floweval.BuildProofCertificate(
		flowir.ExprRef{Arena: call.arena, ID: call.expression}, state,
	)
	value, ok := verifyTestCertificate(certificate)
	if !ok || !flowvalue.SameProofValue(value, constant(3)) {
		t.Fatalf("summary certificate = %#v, %v", value, ok)
	}
	kernel := flowcertificate.KernelProofCertificate(certificate)
	evidence := kernel.Nodes[kernel.Root].Right
	kernel.Nodes[evidence].Value = pkvalue.Constant(4)
	if _, ok := pkexpr.Verify(kernel); ok {
		t.Fatal("mutated summary substitution was accepted")
	}
}

func TestProofCertificateArithmeticReplay(t *testing.T) {
	tests := []struct {
		op          string
		left, right abstractValue
		want        abstractValue
	}{
		{"+", stringConstant("a"), stringConstant("b"), stringConstant("ab")},
		{"==", stringConstant("a"), stringConstant("b"), constant(0)},
		{"!=", stringConstant("a"), stringConstant("b"), constant(1)},
		{"+", interval(1, 2), interval(3, 4), interval(4, 6)},
		{"-", interval(3, 5), interval(1, 2), interval(1, 4)},
		{"*", interval(-2, 3), interval(2, 4), interval(-8, 12)},
		{"/", interval(6, 8), interval(2, 2), interval(3, 4)},
		{"%", interval(-5, 5), constant(3), interval(-2, 2)},
		{"&&", interval(1, 2), interval(-2, -1), constant(1)},
		{"||", interval(-1, 1), interval(2, 3), constant(1)},
		{"^^", constant(0), constant(1), constant(1)},
		{"!&", constant(1), constant(1), constant(0)},
		{"!|", constant(0), constant(0), constant(1)},
		{"==", interval(0, 1), interval(2, 3), constant(0)},
		{"!=", interval(0, 1), interval(2, 3), constant(1)},
		{"<", interval(0, 1), interval(2, 3), constant(1)},
		{"<=", interval(0, 1), interval(1, 2), constant(1)},
		{">", interval(2, 3), interval(0, 1), constant(1)},
		{">=", interval(1, 2), interval(0, 1), constant(1)},
	}
	for _, test := range tests {
		got := replayTestBinary(test.op, test.left, test.right)
		if !flowvalue.SameProofValue(got, test.want) {
			t.Errorf("%#v %s %#v = %#v, want %#v", test.left, test.op, test.right, got, test.want)
		}
	}
	for source, want := range map[string]abstractValue{
		`"a"`:          stringConstant("a"),
		`A:1`:          constant(4),
		`X ? 1 # 2`:    constant(1),
		`TOSTR(1)`:     stringConstant("1"),
		`RAND(4)`:      interval(0, 3),
		`GCLEAR(0, 1)`: interval(0, 1),
	} {
		operand := newOperandIR(source)
		certificate := floweval.BuildProofCertificate(
			flowir.ExprRef{Arena: operand.arena, ID: operand.expression},
			mapStateView{values: abstractEnv{"X": constant(1), "$ARRAY:A:1": constant(4)}},
		)
		got, ok := verifyTestCertificate(certificate)
		if !ok || !flowvalue.SameProofValue(got, want) {
			t.Errorf("%s = %#v, %v, want %#v", source, got, ok, want)
		}
	}
}

func TestProofCertificateResourceKeysAndResults(t *testing.T) {
	keys := []struct {
		effect string
		value  abstractValue
		want   string
		ok     bool
	}{
		{"map", stringConstant("item"), "$STATE:MAP:item", true},
		{"datatable", stringConstant("table"), "$STATE:DT:table", true},
		{"sprite", stringConstant("asset"), "$STATE:SPRITE:ASSET", true},
		{"xml", stringConstant("doc"), "$STATE:XML:doc", true},
		{"xml", constant(2), "$STATE:XML:2", true},
		{"graphics", constant(3), "$STATE:GRAPHICS:3", true},
		{"graphics", interval(1, 2), "", false},
		{"unknown", constant(0), "", false},
	}
	for _, test := range keys {
		got, ok := pkexpr.ResourceStateResultFactKey(test.effect, flowcertificate.KernelProofValue(test.value))
		if got != test.want || ok != test.ok {
			t.Errorf("resource key %s/%#v = %q, %v; want %q, %v", test.effect, test.value, got, ok, test.want, test.ok)
		}
	}

	results := []struct {
		effect, transfer string
		current          abstractValue
		want             abstractValue
	}{
		{"map", "resource-exist", constant(1), constant(1)},
		{"map", "resource-exist", unknown(), interval(0, 1)},
		{"map", "resource-create", constant(0), constant(1)},
		{"map", "resource-conditional-create", constant(1), constant(0)},
		{"map", testResourceRelease, unknown(), constant(1)},
		{"datatable", testResourceRelease, unknown(), constant(1)},
		{"graphics", testResourceRelease, constant(0), constant(0)},
		{"graphics", testResourceRelease, unknown(), interval(0, 1)},
	}
	for _, test := range results {
		got := replayTestResourceResult(test.effect, test.transfer, test.current)
		if !flowvalue.SameProofValue(got, test.want) {
			t.Errorf("%s/%s/%#v = %#v, want %#v", test.effect, test.transfer, test.current, got, test.want)
		}
	}
}

func TestProofCertificateArgumentEvaluationPolicy(t *testing.T) {
	tests := []struct {
		source string
		want   bool
	}{
		{"GCLEAR(0, 1 / 0)", true},
		{"GCLEAR(-1, 1 / 0)", false},
		{`CBGSETBUTTONSPRITE(0, "normal", "hover", 0, 0, 1 / 0)`, true},
		{`CBGSETBUTTONSPRITE(0x1000000, "normal", "hover", 0, 0, 1 / 0)`, false},
	}
	for _, test := range tests {
		operand := newOperandIR(test.source)
		certificate := floweval.BuildProofCertificate(
			flowir.ExprRef{Arena: operand.arena, ID: operand.expression}, mapStateView{},
		)
		if got := flowcertificate.CertificateHasZeroDivision(certificate); got != test.want {
			t.Errorf("%s zero division = %v, want %v", test.source, got, test.want)
		}
	}
}

func TestProofCertificateAllowsOpaqueUnknownCall(t *testing.T) {
	operand := newOperandIR("UNKNOWN_CALL(0) ? 0 # 0")
	certificate := floweval.BuildProofCertificate(
		flowir.ExprRef{Arena: operand.arena, ID: operand.expression}, mapStateView{},
	)
	value, ok := verifyTestCertificate(certificate)
	if !ok || !flowvalue.SameProofValue(value, constant(0)) {
		t.Fatalf("opaque call certificate = %#v, %v", value, ok)
	}
	kernel := flowcertificate.KernelProofCertificate(certificate)
	call := kernel.Nodes[kernel.Root].Left
	kernel.Nodes[call].Value = pkvalue.Constant(1)
	if _, ok := pkexpr.Verify(kernel); ok {
		t.Fatal("unsupported exact call result was accepted")
	}
}

func TestProofCertificateAllowsUnknownArrayActual(t *testing.T) {
	operand := newOperandIR("F(A:X)")
	state := proofSummaryStateView{
		values:    abstractEnv{"$FUNC:F": constant(7)},
		authority: testSummaryAuthorities(testReturnAuthority(t, "F", []string{"P"}, "7", constant(7))),
	}
	certificate := floweval.BuildProofCertificate(
		flowir.ExprRef{Arena: operand.arena, ID: operand.expression}, state,
	)
	value, ok := verifyTestCertificate(certificate)
	if !ok || !flowvalue.SameProofValue(value, constant(7)) {
		t.Fatalf("unknown actual certificate = %#v, %v", value, ok)
	}
}

func TestProofCFGKernelParity(t *testing.T) {
	tests := []struct {
		name      string
		source    []string
		available map[string]bool
		closed    bool
	}{
		{"if", []string{"IF 0", testPrintNo, "ELSE", testPrintYes, "ENDIF"}, nil, false},
		{"sif", []string{"SIF 0", "GOTO DONE", testPrintYes, "$DONE", "RETURN"}, nil, false},
		{"loops", []string{"WHILE 1", "CONTINUE", testPrintNo, "WEND", "REPEAT 0", "BREAK", "REND"}, nil, false},
		{"select", []string{"SELECTCASE 2", "CASE 1", testPrintNo, "CASE 2", testPrintYes, "CASEELSE", testPrintNo, "ENDSELECT"}, nil, false},
		{"unknown select", []string{"SELECTCASE X", "CASE", testPrintNo, "CASE 1", "PRINTL maybe", "ENDSELECT"}, nil, false},
		{"catch", []string{"TRYCCALL F", "PRINTL success", "CATCH", "PRINTL failure", "ENDCATCH"}, map[string]bool{"F": true}, true},
		{"goto", []string{"GOTO DONE", testPrintNo, "$DONE", "RETURN"}, nil, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			nodes := make([]flowcfg.Node, len(test.source))
			for index, source := range test.source {
				nodes[index] = testProofNodeAt(flowir.Location{File: "MAIN.ERB", Line: index + 1}, source)
				if value, ok := flowir.EvalOperandConst(flowcfg.CfgNodeIR(nodes[index]).CachedExpression(), nil); ok {
					nodes[index].Constant, nodes[index].ConstKnown = value, true
				}
			}
			got := verifyProofCFG(ProofCFGCertificate{Nodes: nodes, Available: test.available, ClosedProfile: test.closed})
			context := flowcfg.NewCFGBuildContext(nodes, test.available, test.closed)
			legacyNodes, edges, skip := flowcfg.BuildFunctionCFGTopologyWithContextIn(nodes, context, nil)
			context.ApplyStructuredEdges(legacyNodes, skip)
			context.ApplyStructuredEdges(legacyNodes, edges)
			flowcfg.ApplySIFEdges(legacyNodes, edges, skip)
			flowcfg.ApplyLoopTransfers(legacyNodes, edges)
			want := proofReachableEdges(edges)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("reachable mismatch:\n got %v\nwant %v", got, want)
			}
		})
	}
}

func FuzzProofClaimIntervals(f *testing.F) {
	f.Add(-1, 1, 2)
	f.Add(2, 4, 2)
	f.Fuzz(func(t *testing.T, min, max, limit int) {
		if min > max {
			min, max = max, min
		}
		got := verifyProofClaim(proofRangeClaim(interval(min, max), limit))
		want := limit > 0 && (max < 0 || min >= limit)
		if got != want {
			t.Fatalf("range %d..%d, limit %d: got %v, want %v", min, max, limit, got, want)
		}
	})
}

func FuzzProofKernelExpressionParity(f *testing.F) {
	for _, source := range []string{
		"X + 1", "X && 1 / Y", "X ? Y : 2", "RAND(X)", `TOSTR(X) + "a"`, "A>A&&1",
		"A:X", "!(X != 0)", "X * Y + 3", "0%0", "A000%0A", "A(0)*A", "A%!A%0",
	} {
		f.Add(source, 1, 2)
	}
	f.Fuzz(func(t *testing.T, source string, x, y int) {
		if len(source) > 256 {
			t.Skip()
		}
		arena := flowir.NewExprArena()
		id, parsed := flowir.ParseExprInto(arena, source)
		if !parsed {
			t.Skip()
		}
		operand := testOperand{arena: arena, expression: id, sourceText: source}
		state := mapStateView{values: abstractEnv{"X": constant(x), "Y": constant(y)}}
		certificate := floweval.BuildProofCertificate(
			flowir.ExprRef{Arena: operand.arena, ID: operand.expression}, state,
		)
		got, gotOK := verifyTestCertificate(certificate)
		want, wantOK := verifyProofCertificateLegacy(certificate)
		if gotOK && wantOK && got.Tracked() && !proofOracleContains(want, got) {
			t.Fatalf("%q: kernel = %#v, %v; legacy = %#v, %v", source, got, gotOK, want, wantOK)
		}
	})
}

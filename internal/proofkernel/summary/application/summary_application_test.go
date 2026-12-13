package application

import (
	expr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	policy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	"testing"

	engine "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

type summaryApplicationFacts map[string]engine.SummaryCallCapability

func (facts summaryApplicationFacts) LookupSummary(name string) (engine.SummaryCallCapability, bool) {
	value, ok := facts[name]
	return value, ok
}

func (facts summaryApplicationFacts) LookupSummaryProof(name string) (evidence.SummaryCallProof, bool) {
	value, ok := facts[name]
	if !ok || !value.ValidRevision() {
		return evidence.SummaryCallProof{}, false
	}
	proof := value.CallProof()
	return proof, proof.Valid()
}

func applicationCapability(t *testing.T, function engine.SummaryFunction) engine.SummaryCallCapability {
	t.Helper()
	function.RequestCapability = true
	cap := engine.VerifySummaryClaims([]engine.SummaryFunction{function}, nil)[function.Name].Capability
	if !cap.Valid() {
		t.Fatal("fixture capability was not issued")
	}
	return engine.SummaryCallCapability{Capability: cap, Revision: cap.SourceRevision()}
}

func bindSummaryActual(t *testing.T, certificate *expr.ExprCertificate, node uint32, witness SummaryActualWitness) {
	t.Helper()
	if !BindSummaryActuals(certificate, node, witness) {
		t.Fatalf("could not bind summary actual at node %d", node)
	}
}

func bindSummaryApplication(t *testing.T, certificate *expr.ExprCertificate, node uint32, witness SummaryActualWitness) {
	t.Helper()
	if witness.Evaluation == nil {
		certificate.EvaluationSources = evaluationTestSources{1: "RETURNF " + certificate.Source}
		evaluation, ok := expr.BindStatementEvaluation(*certificate, 1)
		if !ok {
			t.Fatalf("could not bind summary evaluation context at node %d", node)
		}
		witness.Evaluation = &evaluation
	}
	bindSummaryActual(t, certificate, node, witness)
	reader, ok := certificate.Summaries.(summaryApplicationFacts)
	if !ok {
		t.Fatal("summary reader does not expose the test capability map")
	}
	if node >= uint32(len(certificate.Nodes)) {
		t.Fatalf("invalid summary node %d", node)
	}
	expression := certificate.Nodes[node]
	if expression.Count == 0 || uint64(expression.First)+uint64(expression.Count) > uint64(len(certificate.Args)) {
		t.Fatalf("invalid summary arguments at node %d", node)
	}
	actuals := make([]value2.Value, expression.Count)
	for index := range actuals {
		child := certificate.Args[expression.First+uint32(index)]
		copy := *certificate
		copy.Source, copy.Root = "", child
		var valid bool
		actuals[index], valid = expr.Verify(copy)
		if !valid {
			t.Fatalf("could not replay summary actual %d at node %d", index, node)
		}
	}
	if _, ok := reader[witness.Site.Target]; !ok {
		t.Fatalf("missing summary capability %q", witness.Site.Target)
	}
	proof, ok := IssueSummaryApplicationProof(SummaryApplicationContext{
		Certificate: *certificate, Summaries: reader, Witnesses: map[uint32]SummaryActualWitness{node: witness},
	}, node, expression.Symbol, actuals)
	if !ok {
		t.Fatalf("could not issue summary application proof at node %d", node)
	}
	if certificate.SummaryApplications == nil {
		certificate.SummaryApplications = make(map[uint32]evidence.SummaryApplicationProof)
	}
	certificate.SummaryApplications[node] = proof
}

func TestSummaryApplicationIndependentlyBindsExpansion(t *testing.T) {
	bundle := applicationCapability(t, engine.SummaryFunction{
		Name: "F", Header: "@F(ARG)", Parameters: []string{"ARG"}, RefParameters: []bool{false},
		CFG:             graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF ARG + 1"}}},
		ClaimExpression: "ARG + 1", ClaimDependencies: []uint64{1}, ClaimPure: true, ClaimMayReturn: true,
	})
	certificate := expr.ExprCertificate{
		Nodes: []expr.ExprNode{{},
			{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: value2.Constant(2)},
			{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: value2.Constant(3)},
			{Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "F", Left: 2, Count: 1},
		},
		Args: []uint32{1}, Root: 3, Source: "F(2)", Summaries: summaryApplicationFacts{"F": bundle},
	}
	if value, ok := expr.Verify(certificate); !ok || value != value2.Constant(3) {
		t.Fatalf("independent application failed: %+v %v", value, ok)
	}
	certificate.Nodes[2].Value = value2.Constant(7)
	if _, ok := expr.Verify(certificate); ok {
		t.Fatal("forged expanded return accepted")
	}
	certificate.Nodes[3].Left = 0
	if value, ok := expr.Verify(certificate); !ok || value != value2.Constant(3) {
		t.Fatal("application depended on analyzer expansion")
	}
	certificate.Source = "F(9)"
	if _, ok := expr.Verify(certificate); ok {
		t.Fatal("source argument mutation accepted")
	}
	certificate.Source = "F(2)"
	changed := bundle
	changed.Revision = proofsource.Revision{}
	certificate.Summaries = summaryApplicationFacts{"F": changed}
	if _, ok := expr.Verify(certificate); ok {
		t.Fatal("missing current revision accepted")
	}
	certificate.Summaries = nil
	if _, ok := expr.Verify(certificate); ok {
		t.Fatal("missing capability accepted")
	}
}

func TestBindApplicationsLeavesUnselectedSummaryBranchUnbound(t *testing.T) {
	certificate := expr.ExprCertificate{
		Nodes: []expr.ExprNode{{},
			{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: value2.Constant(1)},
			{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: value2.Constant(2)},
			{Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "MISSING"},
			{Kind: expr.ExprConditional, Left: 1, Right: 2, Third: 3},
		},
		Root: 4, Source: "1 ? 2 # MISSING()",
	}
	if !BindApplications(&certificate, SummaryApplicationMap{}, nil) {
		t.Fatal("unselected summary branch prevented application binding")
	}
	if value, ok := expr.Verify(certificate); !ok || value != value2.Constant(2) {
		t.Fatalf("selected branch = %v/%v, want 2/true", value, ok)
	}
}

func TestSummaryApplicationBindsCapabilitySyntaxPolicy(t *testing.T) {
	bundle := applicationCapability(t, engine.SummaryFunction{
		Name: "F", Header: "@F(ARG)", Parameters: []string{"ARG"}, RefParameters: []bool{false},
		CFG:             graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF ARG + 1"}}},
		ClaimExpression: "ARG + 1", ClaimDependencies: []uint64{1}, ClaimPure: true, ClaimMayReturn: true,
	})
	certificate := expr.ExprCertificate{
		Nodes: []expr.ExprNode{{},
			{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: value2.Constant(2)},
			{Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "F", Count: 1},
		},
		Args: []uint32{1}, Root: 2, Source: "F(2)", SyntaxPolicy: policy.SyntaxPolicy{Configured: true},
		Summaries: summaryApplicationFacts{"F": bundle},
	}
	if _, ok := expr.Verify(certificate); ok {
		t.Fatal("summary capability crossed syntax policy boundary")
	}
}

func TestSummaryApplicationRequiresRefActualEvidence(t *testing.T) {
	bundle := applicationCapability(t, engine.SummaryFunction{
		Name: "F", Header: "@F(INPUT)", Parameters: []string{"INPUT"}, RefParameters: []bool{true},
		Declarations: []string{"#DIM REF INPUT"}, CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF 1"}}},
		ClaimReturn: value2.Constant(1), ClaimMayReturn: true,
	})
	certificate := expr.ExprCertificate{
		Nodes: []expr.ExprNode{{},
			{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: value2.Constant(7)},
			{Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "F", Count: 1},
		},
		Args: []uint32{1}, Root: 2, Source: "F(7)", Summaries: summaryApplicationFacts{"F": bundle},
	}
	if _, valid := expr.Verify(certificate); valid {
		t.Fatal("scalar value substituted for an unauthenticated REF actual")
	}
}

func TestSummaryApplicationReadsAuthenticatedWholeRefArray(t *testing.T) {
	bundle := applicationCapability(t, engine.SummaryFunction{
		Name: "F", Header: "@F(USER_INPUT)", Parameters: []string{"USER_INPUT"}, RefParameters: []bool{true},
		Declarations:    []string{"#DIM REF USER_INPUT, 0"},
		CFG:             graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF USER_INPUT:0"}}},
		ClaimExpression: "USER_INPUT:0", ClaimDependencies: []uint64{1}, ClaimPure: true, ClaimMayReturn: true, ReturnDirective: "#FUNCTION",
	})
	witness := SummaryActualWitness{
		Expression: "F(USER_INPUT)",
		Site:       CallSiteWitness{Source: "CALL F(USER_INPUT)", Command: "CALL", Target: "F", Actuals: []CallSiteActual{{Kind: CallSiteActualName, Name: "USER_INPUT"}}},
		Declarations: map[int]proofsource.ArrayDeclarationWitness{0: {
			Source: "#DIM USER_INPUT, 3", File: "MAIN.ERB", Line: 1, Name: "USER_INPUT", Dimension: 1, Size: 3,
			Digest: engine.LineageSourceDigest("#DIM USER_INPUT, 3"),
		}},
		Facts: map[string]expr.Fact{"$ARRAY:USER_INPUT:0": {Value: value2.Constant(7), Auth: "input:0"}},
	}
	certificate := expr.ExprCertificate{
		Nodes: []expr.ExprNode{{}, {Kind: expr.ExprFact, Provenance: expr.MutableFactProvenance, Symbol: "USER_INPUT"},
			{Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "F", Count: 1}},
		Args: []uint32{1}, Root: 2, Source: "F(USER_INPUT)", Facts: factMap{"$ARRAY:USER_INPUT:0": {Value: value2.Constant(7), Auth: "input:0"}},
		Summaries: summaryApplicationFacts{"F": bundle},
	}
	bindSummaryApplication(t, &certificate, 2, witness)
	bindTestEvaluation(t, &certificate, "RETURNF F(USER_INPUT)")
	if value, ok := expr.Verify(certificate); !ok || value != value2.Constant(7) {
		t.Fatalf("authenticated REF array application = %#v, %v", value, ok)
	}
	certificate.EvaluationSources = evaluationTestSources{1: "RETURNF F(USER_INPUT)"}
	evaluation, ok := expr.BindStatementEvaluation(certificate, 1)
	if !ok {
		t.Fatal("valid REF evaluation was not bound")
	}
	witness.Evaluation = &evaluation
	for name, mutate := range map[string]func(*SummaryActualWitness){
		"actual": func(w *SummaryActualWitness) {
			w.Site.Actuals = []CallSiteActual{{Kind: CallSiteActualName, Name: "OTHER"}}
		},
		"declaration": func(w *SummaryActualWitness) {
			d := w.Declarations[0]
			d.Digest = "stale"
			w.Declarations[0] = d
		},
		"fact": func(w *SummaryActualWitness) {
			w.Facts["$ARRAY:USER_INPUT:0"] = expr.Fact{Value: value2.Constant(7), Auth: "stale"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := certificate
			candidate.SummaryActuals, candidate.SummaryApplications = nil, nil
			changed := witness
			changed.Declarations = map[int]proofsource.ArrayDeclarationWitness{0: witness.Declarations[0]}
			changed.Facts = map[string]expr.Fact{"$ARRAY:USER_INPUT:0": witness.Facts["$ARRAY:USER_INPUT:0"]}
			mutate(&changed)
			if BindSummaryActuals(&candidate, 2, changed) {
				_, ok := IssueSummaryApplicationProof(SummaryApplicationContext{
					Certificate: candidate, Summaries: candidate.Summaries.(summaryApplicationFacts),
					Witnesses: map[uint32]SummaryActualWitness{2: changed},
				}, 2, "F", []value2.Value{value2.Unknown()})
				if ok {
					t.Fatal("mutated REF witness received application proof")
				}
			}
		})
	}
}

func TestSummaryApplicationRejectsRefWriteAndUnknownArrayFacts(t *testing.T) {
	function := engine.SummaryFunction{
		Name: "F", Header: "@F(USER_INPUT)", Parameters: []string{"USER_INPUT"}, RefParameters: []bool{true},
		Declarations:    []string{"#DIM REF USER_INPUT, 0"},
		CFG:             graph.CFGCertificate{Nodes: []graph.Node{{Source: "USER_INPUT = 1"}, {Source: "RETURNF USER_INPUT:0"}}},
		ClaimExpression: "USER_INPUT:0", ClaimDependencies: []uint64{1}, ClaimPure: false, ClaimMayReturn: true, ReturnDirective: "#FUNCTION",
	}
	bundle := applicationCapability(t, function)
	witness := SummaryActualWitness{
		Expression: "F(USER_INPUT)",
		Site:       CallSiteWitness{Source: "CALL F(USER_INPUT)", Command: "CALL", Target: "F", Actuals: []CallSiteActual{{Kind: CallSiteActualName, Name: "USER_INPUT"}}},
		Declarations: map[int]proofsource.ArrayDeclarationWitness{0: {
			Source: "#DIM USER_INPUT, 3", File: "MAIN.ERB", Line: 1, Name: "USER_INPUT", Dimension: 1, Size: 3,
			Digest: engine.LineageSourceDigest("#DIM USER_INPUT, 3"),
		}},
		Facts: map[string]expr.Fact{"$ARRAY:USER_INPUT:0": {Value: value2.Constant(7), Auth: "input:0"}},
	}
	certificate := expr.ExprCertificate{
		Nodes: []expr.ExprNode{{}, {Kind: expr.ExprFact, Provenance: expr.MutableFactProvenance, Symbol: "USER_INPUT"},
			{Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "F", Count: 1}}, Args: []uint32{1}, Root: 2,
		Source: "F(USER_INPUT)", Facts: factMap{"$ARRAY:USER_INPUT:0": {Value: value2.Constant(7), Auth: "input:0"}},
		Summaries: summaryApplicationFacts{"F": bundle},
	}
	certificate.EvaluationSources = evaluationTestSources{1: "RETURNF F(USER_INPUT)"}
	evaluation, ok := expr.BindStatementEvaluation(certificate, 1)
	if !ok {
		t.Fatal("REF write evaluation was not bound")
	}
	witness.Evaluation = &evaluation
	if !BindSummaryActuals(&certificate, 2, witness) {
		t.Fatal("valid REF actual was not bound")
	}
	if _, ok := IssueSummaryApplicationProof(SummaryApplicationContext{
		Certificate: certificate, Summaries: certificate.Summaries.(summaryApplicationFacts),
		Witnesses: map[uint32]SummaryActualWitness{2: witness},
	}, 2, "F", []value2.Value{value2.Unknown()}); ok {
		t.Fatal("REF write received an application proof")
	}
	if _, ok := expr.Verify(certificate); ok {
		t.Fatal("REF write was accepted")
	}

	readOnly := function
	readOnly.CFG.Nodes = []graph.Node{{Source: "RETURNF USER_INPUT:0"}}
	readOnly.ClaimPure = true
	readOnlyBundle := applicationCapability(t, readOnly)
	readOnlyWitness := witness
	readOnlyWitness.Declarations = map[int]proofsource.ArrayDeclarationWitness{0: {
		Source: "#DIM USER_INPUT, 3", File: "MAIN.ERB", Line: 1, Name: "USER_INPUT", Dimension: 1, Size: 3,
		Digest: engine.LineageSourceDigest("#DIM USER_INPUT, 3"),
	}}
	readOnlyWitness.Facts = map[string]expr.Fact{"$ARRAY:USER_INPUT:0": {Value: value2.Constant(7), Auth: "input:0"}}
	readOnlyCertificate := certificate
	readOnlyCertificate.Summaries = summaryApplicationFacts{"F": readOnlyBundle}
	readOnlyCertificate.Facts = factMap{"$ARRAY:USER_INPUT:0": {Value: value2.Constant(7), Auth: "input:0"}}
	bindSummaryApplication(t, &readOnlyCertificate, 2, readOnlyWitness)
	if value, ok := expr.Verify(readOnlyCertificate); !ok || value != value2.Constant(7) {
		t.Fatalf("read-only REF application = %v/%v", value, ok)
	}
	readOnlyCertificate.Facts = factMap{}
	if _, ok := expr.Verify(readOnlyCertificate); ok {
		t.Fatal("missing authenticated array fact was accepted")
	}
}

func TestSummaryApplicationReadsRefArrayAtCertifiedNumericFormalIndex(t *testing.T) {
	function := engine.SummaryFunction{
		Name: "F", Header: "@F(USER_INPUT, USER_INDEX)", Parameters: []string{"USER_INPUT", "USER_INDEX"},
		RefParameters: []bool{true, false}, Declarations: []string{"#DIM REF USER_INPUT, 0, 0", "#DIM USER_INDEX"},
		CFG:             graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF USER_INPUT:USER_INDEX:1"}}},
		ClaimExpression: "USER_INPUT:USER_INDEX:1", ClaimDependencies: []uint64{3}, ClaimPure: true,
		ClaimMayReturn: true, ReturnDirective: "#FUNCTION", RequestCapability: true,
	}
	verification := engine.VerifySummaryClaims([]engine.SummaryFunction{function}, nil)["F"]
	bundle := engine.SummaryCallCapability{Capability: verification.Capability, Revision: verification.Capability.SourceRevision()}
	declaration := "#DIM USER_INPUT, 2, 3"
	fact := expr.Fact{Value: value2.Constant(7), Auth: "input:1:1"}
	witness := SummaryActualWitness{
		Expression: "F(USER_INPUT, 1)",
		Site: CallSiteWitness{Source: "CALL F(USER_INPUT, 1)", Command: "CALL", Target: "F", Actuals: []CallSiteActual{
			{Kind: CallSiteActualName, Name: "USER_INPUT"}, {Kind: CallSiteActualInvalid},
		}},
		Declarations: map[int]proofsource.ArrayDeclarationWitness{0: {
			Source: declaration, File: "MAIN.ERB", Line: 1, Name: "USER_INPUT", Dimension: 2,
			Size: 2, Dimensions: []int{2, 3}, Digest: engine.LineageSourceDigest(declaration),
		}},
		Facts: map[string]expr.Fact{"$ARRAY:USER_INPUT:1:1": fact},
	}
	certificate := expr.ExprCertificate{
		Nodes: []expr.ExprNode{{}, {Kind: expr.ExprFact, Provenance: expr.MutableFactProvenance, Symbol: "USER_INPUT"},
			{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: value2.Constant(1)},
			{Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "F", Count: 2}},
		Args: []uint32{1, 2}, Root: 3, Source: "F(USER_INPUT, 1)",
		Facts: factMap{"$ARRAY:USER_INPUT:1:1": fact}, Summaries: summaryApplicationFacts{"F": bundle},
	}
	bindSummaryApplication(t, &certificate, 3, witness)
	bindTestEvaluation(t, &certificate, "RETURNF F(USER_INPUT, 1)")
	if value, ok := expr.Verify(certificate); !ok || value != value2.Constant(7) {
		t.Fatalf("certified formal-index REF application = %#v, %v", value, ok)
	}
	t.Run("index mutation", func(t *testing.T) {
		mutated := certificate
		mutated.Nodes = append([]expr.ExprNode(nil), certificate.Nodes...)
		mutated.Nodes[2].Value = value2.Constant(0)
		if _, ok := expr.Verify(mutated); ok {
			t.Fatal("mutated actual index was accepted")
		}
	})
	t.Run("element mutation", func(t *testing.T) {
		mutated := certificate
		mutated.Facts = factMap{"$ARRAY:USER_INPUT:1:2": fact}
		bindTestEvaluation(t, &mutated, "RETURNF F(USER_INPUT, 1)")
		if _, ok := expr.Verify(mutated); ok {
			t.Fatal("different element fact was accepted")
		}
	})
}

func TestSummaryApplicationRejectsNonExactFormalIndex(t *testing.T) {
	bundle := applicationCapability(t, engine.SummaryFunction{
		Name: "F", Header: "@F(USER_INPUT, USER_INDEX)", Parameters: []string{"USER_INPUT", "USER_INDEX"},
		RefParameters: []bool{true, false}, Declarations: []string{"#DIM REF USER_INPUT, 0, 0", "#DIM USER_INDEX"},
		CFG:             graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF USER_INPUT:USER_INDEX:1"}}},
		ClaimExpression: "USER_INPUT:USER_INDEX:1", ClaimDependencies: []uint64{3}, ClaimPure: true,
		ClaimMayReturn: true, ReturnDirective: "#FUNCTION",
	})
	certificate := expr.ExprCertificate{
		Nodes: []expr.ExprNode{{}, {Kind: expr.ExprFact, Provenance: expr.MutableFactProvenance, Symbol: "USER_INPUT"},
			{Kind: expr.ExprFact, Provenance: expr.MutableFactProvenance, Symbol: "USER_INDEX", Value: value2.Constant(1), Auth: "index", Present: true},
			{Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "F", Count: 2}},
		Args: []uint32{1, 2}, Root: 3, Source: "F(USER_INPUT, USER_INDEX)", Summaries: summaryApplicationFacts{"F": bundle},
		Facts: factMap{"USER_INDEX": {Value: value2.Constant(1), Auth: "index"}, "$ARRAY:USER_INPUT:1:1": {Value: value2.Constant(7), Auth: "input:1:1"}},
	}
	declaration := "#DIM USER_INPUT, 2, 3"
	witness := SummaryActualWitness{
		Expression: certificate.Source,
		Site: CallSiteWitness{Source: "CALL F(USER_INPUT, USER_INDEX)", Command: "CALL", Target: "F", Actuals: []CallSiteActual{
			{Kind: CallSiteActualName, Name: "USER_INPUT"}, {Kind: CallSiteActualName, Name: "USER_INDEX"},
		}},
		Declarations: map[int]proofsource.ArrayDeclarationWitness{0: {
			Source: declaration, File: "MAIN.ERB", Line: 1, Name: "USER_INPUT", Dimension: 2,
			Size: 2, Dimensions: []int{2, 3}, Digest: engine.LineageSourceDigest(declaration),
		}},
		Facts: map[string]expr.Fact{"$ARRAY:USER_INPUT:1:1": {Value: value2.Constant(7), Auth: "input:1:1"}},
	}
	certificate.EvaluationSources = evaluationTestSources{1: "RETURNF F(USER_INPUT, USER_INDEX)"}
	evaluation, ok := expr.BindStatementEvaluation(certificate, 1)
	if !ok {
		t.Fatal("valid indexed call evaluation was not bound")
	}
	witness.Evaluation = &evaluation
	bindSummaryApplication(t, &certificate, 3, witness)
	if value, ok := expr.Verify(certificate); !ok || value != value2.Constant(7) {
		t.Fatalf("exact formal index baseline = %v/%v", value, ok)
	}
	certificate.Nodes[2].Value = value2.Interval(0, 1)
	certificate.Facts = factMap{"USER_INDEX": {Value: value2.Interval(0, 1), Auth: "index"}, "$ARRAY:USER_INPUT:1:1": {Value: value2.Constant(7), Auth: "input:1:1"}}
	certificate.SummaryActuals, certificate.SummaryApplications = nil, nil
	if !BindSummaryActuals(&certificate, 3, witness) {
		t.Fatal("valid REF actual was not bound for a non-exact index")
	}
	if _, ok := IssueSummaryApplicationProof(SummaryApplicationContext{
		Certificate: certificate, Summaries: certificate.Summaries.(summaryApplicationFacts),
		Witnesses: map[uint32]SummaryActualWitness{3: witness},
	}, 3, "F", []value2.Value{value2.Unknown(), value2.Interval(0, 1)}); ok {
		t.Fatal("non-exact formal index received application proof")
	}
}

func TestSummaryApplicationReadsAuthenticatedWholeRefRankTwoArray(t *testing.T) {
	bundle := applicationCapability(t, engine.SummaryFunction{
		Name: "F", Header: "@F(USER_INPUT)", Parameters: []string{"USER_INPUT"}, RefParameters: []bool{true},
		Declarations:    []string{"#DIM REF USER_INPUT, 0, 0"},
		CFG:             graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF USER_INPUT:1:2"}}},
		ClaimExpression: "USER_INPUT:1:2", ClaimDependencies: []uint64{1}, ClaimPure: true,
		ClaimMayReturn: true, ReturnDirective: "#FUNCTION",
	})
	declaration := "#DIM USER_INPUT, 3, 4"
	fact := expr.Fact{Value: value2.Constant(7), Auth: "input:1:2"}
	witness := SummaryActualWitness{
		Expression: "F(USER_INPUT)",
		Site:       CallSiteWitness{Source: "CALL F(USER_INPUT)", Command: "CALL", Target: "F", Actuals: []CallSiteActual{{Kind: CallSiteActualName, Name: "USER_INPUT"}}},
		Declarations: map[int]proofsource.ArrayDeclarationWitness{0: {
			Source: declaration, File: "MAIN.ERB", Line: 1, Name: "USER_INPUT", Dimension: 2,
			Size: 3, Dimensions: []int{3, 4}, Digest: engine.LineageSourceDigest(declaration),
		}},
		Facts: map[string]expr.Fact{"$ARRAY:USER_INPUT:1:2": fact},
	}
	certificate := expr.ExprCertificate{
		Nodes: []expr.ExprNode{{}, {Kind: expr.ExprFact, Provenance: expr.MutableFactProvenance, Symbol: "USER_INPUT"},
			{Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "F", Count: 1}},
		Args: []uint32{1}, Root: 2, Source: "F(USER_INPUT)",
		Facts: factMap{"$ARRAY:USER_INPUT:1:2": fact}, Summaries: summaryApplicationFacts{"F": bundle},
	}
	bindSummaryApplication(t, &certificate, 2, witness)
	bindTestEvaluation(t, &certificate, "RETURNF F(USER_INPUT)")
	if value, ok := expr.Verify(certificate); !ok || value != value2.Constant(7) {
		t.Fatalf("authenticated rank-two REF array application = %#v, %v", value, ok)
	}
}

func TestSummaryApplicationRejectsRankTwoRefWitnessMutations(t *testing.T) {
	declaration := "#DIM USER_INPUT, 3, 4"
	base := func() (expr.ExprCertificate, SummaryActualWitness) {
		bundle := applicationCapability(t, engine.SummaryFunction{
			Name: "F", Header: "@F(USER_INPUT)", Parameters: []string{"USER_INPUT"}, RefParameters: []bool{true},
			Declarations:    []string{"#DIM REF USER_INPUT, 0, 0"},
			CFG:             graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF USER_INPUT:1:2"}}},
			ClaimExpression: "USER_INPUT:1:2", ClaimDependencies: []uint64{1}, ClaimPure: true,
			ClaimMayReturn: true, ReturnDirective: "#FUNCTION",
		})
		fact := expr.Fact{Value: value2.Constant(7), Auth: "input:1:2"}
		witness := SummaryActualWitness{
			Expression: "F(USER_INPUT)",
			Site:       CallSiteWitness{Source: "CALL F(USER_INPUT)", Command: "CALL", Target: "F", Actuals: []CallSiteActual{{Kind: CallSiteActualName, Name: "USER_INPUT"}}},
			Declarations: map[int]proofsource.ArrayDeclarationWitness{0: {
				Source: declaration, File: "MAIN.ERB", Line: 1, Name: "USER_INPUT", Dimension: 2,
				Size: 3, Dimensions: []int{3, 4}, Digest: engine.LineageSourceDigest(declaration),
			}}, Facts: map[string]expr.Fact{"$ARRAY:USER_INPUT:1:2": fact},
		}
		certificate := expr.ExprCertificate{
			Nodes: []expr.ExprNode{{}, {Kind: expr.ExprFact, Provenance: expr.MutableFactProvenance, Symbol: "USER_INPUT"},
				{Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "F", Count: 1}},
			Args: []uint32{1}, Root: 2, Source: "F(USER_INPUT)", Facts: factMap{"$ARRAY:USER_INPUT:1:2": fact},
			Summaries: summaryApplicationFacts{"F": bundle},
		}
		certificate.EvaluationSources = evaluationTestSources{1: "RETURNF F(USER_INPUT)"}
		evaluation, ok := expr.BindStatementEvaluation(certificate, 1)
		if !ok {
			t.Fatal("valid rank-two evaluation was not bound")
		}
		witness.Evaluation = &evaluation
		bindSummaryApplication(t, &certificate, 2, witness)
		if value, ok := expr.Verify(certificate); !ok || value != value2.Constant(7) {
			t.Fatalf("valid rank-two baseline = %v/%v", value, ok)
		}
		return certificate, witness
	}
	for name, mutate := range map[string]func(*SummaryActualWitness){
		"actual-rank": func(w *SummaryActualWitness) {
			declaration := w.Declarations[0]
			declaration.Source = "#DIM USER_INPUT, 3"
			declaration.Dimension = 1
			declaration.Dimensions = []int{3}
			declaration.Digest = engine.LineageSourceDigest(declaration.Source)
			w.Declarations[0] = declaration
		},
		"rank": func(w *SummaryActualWitness) {
			declaration := w.Declarations[0]
			declaration.Dimensions = []int{3}
			w.Declarations[0] = declaration
		},
		"dimension": func(w *SummaryActualWitness) {
			declaration := w.Declarations[0]
			declaration.Dimensions = []int{3, 5}
			w.Declarations[0] = declaration
		},
		"fact": func(w *SummaryActualWitness) {
			w.Facts = map[string]expr.Fact{"$ARRAY:USER_INPUT:1:3": {Value: value2.Constant(7), Auth: "input:1:2"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			certificate, witness := base()
			mutate(&witness)
			certificate.SummaryActuals = nil
			certificate.SummaryApplications = nil
			if BindSummaryActuals(&certificate, 2, witness) {
				_, ok := IssueSummaryApplicationProof(SummaryApplicationContext{
					Certificate: certificate, Summaries: certificate.Summaries.(summaryApplicationFacts),
					Witnesses: map[uint32]SummaryActualWitness{2: witness},
				}, 2, "F", []value2.Value{value2.Unknown()})
				if ok {
					t.Fatal("mutated rank-two REF witness received application proof")
				}
			}
		})
	}
}

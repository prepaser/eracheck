package proof

import (
	"testing"

	contracts "github.com/prepaser/eracheck/internal/contracts"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestResourceFactLineageCertifiesLiteralTransitions(t *testing.T) {
	for _, test := range []struct {
		name, mutation, condition string
		family                    contracts.BuiltinResourceFamily
		key                       string
		value                     flowvalue.Value
	}{
		{"map release", `MAP_RELEASE "missing"`, `IF MAP_EXIST("missing")`, contracts.BuiltinResourceMap, "missing", flowvalue.Constant(0)},
		{"map create", `MAP_CREATE "created"`, `IF MAP_EXIST("created")`, contracts.BuiltinResourceMap, "created", flowvalue.Constant(1)},
		{"xml release", `XML_RELEASE 1`, `IF XML_EXIST(1)`, contracts.BuiltinResourceXML, "1", flowvalue.Constant(0)},
		{"datatable release", `DT_RELEASE "missing"`, `IF DT_EXIST("missing")`, contracts.BuiltinResourceDataTable, "missing", flowvalue.Constant(0)},
	} {
		t.Run(test.name, func(t *testing.T) {
			nodes := []flowcfg.Node{cfgPrivateProofNode(test.mutation), cfgPrivateProofNode(test.condition)}
			verifier := resourceTestVerifier(nodes)
			fact := "$STATE:" + resourceFamilyName(test.family) + ":" + test.key
			if !verifier.VerifyResourceOrigin(1, fact, test.value) {
				t.Fatalf("resource transition was not authenticated: family=%v key=%q", test.family, test.key)
			}
		})
	}
}

func TestResourceFactLineageRejectsUncertainTransitions(t *testing.T) {
	tests := []struct {
		name, mutation, condition, key string
	}{
		{"dynamic key", "MAP_RELEASE NAME", "IF MAP_EXIST(NAME)", "NAME"},
		{"unknown call", `MAP_RELEASE "missing"`, "CALL UNKNOWN", "missing"},
		{"conditional create", `SPRITECREATE "Asset", 0`, `IF SPRITECREATED("asset")`, "ASSET"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			nodes := []flowcfg.Node{cfgPrivateProofNode(test.mutation), cfgPrivateProofNode(test.condition)}
			if test.name == "unknown call" {
				nodes = append(nodes, cfgPrivateProofNode(`IF MAP_EXIST("missing")`))
			}
			verifier := resourceTestVerifier(nodes)
			family := contracts.BuiltinResourceMap
			value := flowvalue.Constant(0)
			if test.name == "conditional create" {
				family, value = contracts.BuiltinResourceSprite, flowvalue.Constant(1)
			}
			fact := "$STATE:" + resourceFamilyName(family) + ":" + test.key
			if verifier.VerifyResourceOriginKernel(len(nodes)-1, family, test.key, fact, value) {
				t.Fatal("uncertain resource transition was authenticated")
			}
		})
	}
}

func TestResourceFactLineageCertifiesEqualBranchLifecycle(t *testing.T) {
	nodes := []flowcfg.Node{
		cfgPrivateProofNode("IF FLAG"), cfgPrivateProofNode(`MAP_CREATE "items"`),
		cfgPrivateProofNode("ELSE"), cfgPrivateProofNode(`MAP_CREATE "items"`),
		cfgPrivateProofNode("ENDIF"), cfgPrivateProofNode(`IF MAP_EXIST("items")`),
	}
	verifier := resourceTestVerifier(nodes)
	if !verifier.VerifyResourceOriginKernel(5, contracts.BuiltinResourceMap, "items", "$STATE:MAP:items", flowvalue.Constant(1)) {
		t.Fatal("equal branch resource lifecycle was rejected")
	}
}

func TestResourceFactLineageSilencesUnequalBranchLifecycle(t *testing.T) {
	nodes := []flowcfg.Node{
		cfgPrivateProofNode("IF FLAG"), cfgPrivateProofNode(`MAP_CREATE "items"`),
		cfgPrivateProofNode("ELSE"), cfgPrivateProofNode(`MAP_RELEASE "items"`),
		cfgPrivateProofNode("ENDIF"), cfgPrivateProofNode(`IF MAP_EXIST("items")`),
	}
	verifier := resourceTestVerifier(nodes)
	if verifier.VerifyResourceOriginKernel(5, contracts.BuiltinResourceMap, "items", "$STATE:MAP:items", flowvalue.Constant(1)) {
		t.Fatal("unequal branch resource lifecycle was authenticated")
	}
}

func TestResourceFactLineageUsesExactExistenceBranch(t *testing.T) {
	nodes := []flowcfg.Node{
		cfgPrivateProofNode(`IF MAP_EXIST("items")`), cfgPrivateProofNode("PRINTL present"),
		cfgPrivateProofNode("ELSE"), cfgPrivateProofNode(`MAP_RELEASE "items"`),
		cfgPrivateProofNode("ENDIF"),
	}
	verifier := resourceTestVerifier(nodes)
	if !verifier.VerifyResourceOriginKernel(1, contracts.BuiltinResourceMap, "items", "$STATE:MAP:items", flowvalue.Constant(1)) {
		t.Fatal("existing map was not authenticated in the true branch")
	}
	if verifier.VerifyResourceOriginKernel(1, contracts.BuiltinResourceMap, "items", "$STATE:MAP:items", flowvalue.Constant(0)) {
		t.Fatal("true branch authenticated a missing map")
	}
	if !verifier.VerifyResourceOriginKernel(3, contracts.BuiltinResourceMap, "items", "$STATE:MAP:items", flowvalue.Constant(0)) {
		t.Fatal("missing map was not authenticated in the false branch")
	}
}

func TestResourceExistenceEdgeRefinementState(t *testing.T) {
	nodes := []flowcfg.Node{cfgPrivateProofNode(`IF !SPRITECREATED("asset")`), cfgPrivateProofNode(`IF SPRITEWIDTH("asset") != 0`), cfgPrivateProofNode("PRINTL dead"), cfgPrivateProofNode("ENDIF"), cfgPrivateProofNode("ENDIF")}
	present, family, key, ok := resourceExistenceConditionFact(nodes[0])
	if !ok || present || family != contracts.BuiltinResourceSprite || key != "ASSET" {
		t.Fatalf("sprite condition = %v, %v, %q, %v", present, family, key, ok)
	}
	compiled := flowcfg.CompileFunctionWithOptions(nodes, nil, nil, false, "")
	nodes, edges := compiled.Nodes, compiled.Edges
	flowcfg.ApplySIFEdges(nodes, edges, compiled.SkipEdges)
	flowcfg.ApplyLoopTransfers(nodes, edges)
	states := propagateAbstractCFGStateTable(nodes, edges, flowvalue.Env{}, nil, nil, nil, "")
	state, reached := states.Reader(1)
	if !reached {
		t.Fatal("sprite branch was not reached")
	}
	fact, present := state.LookupFact(flowstate.NewFactKey("$STATE:SPRITE:ASSET"))
	if !present || !fact.IsConstant() || fact.Min != 0 {
		t.Fatalf("sprite branch state = %#v/%v", fact, present)
	}
	verifier := runtimeFactLineageVerifier{nodes: nodes, states: states, proof: &flowcertificate.SourceAuthorities{Profile: pkvalue.EngineEmueraEM}}
	if !verifier.VerifyResourceOriginKernel(1, contracts.BuiltinResourceSprite, "ASSET", "$STATE:SPRITE:ASSET", flowvalue.Constant(0)) {
		t.Fatal("sprite branch kernel lineage was rejected")
	}

	condition := flowcfg.CfgNodeIR(nodes[1]).CachedExpression()
	if !verifier.VerifyExpression(1, flowir.ExprRef{Arena: condition.Arena, ID: condition.Expression}) {
		t.Fatal("sprite branch expression lineage was rejected")
	}
}

func TestResourceKernelLineagePreservesPriorBranchesAndOtherKeys(t *testing.T) {
	sources := []string{`MAP_RELEASE "m"`, `IF MAP_EXIST("m")`, `PRINTL dead`, `ENDIF`, `MAP_CREATE "m"`, `IF !MAP_EXIST("m")`, `PRINTL dead`, `ENDIF`, `MAP_RELEASE "other"`, `IF MAP_EXIST("m")`, `PRINTL live`, `ENDIF`}
	nodes := make([]flowcfg.Node, len(sources))
	for index, source := range sources {
		nodes[index] = cfgPrivateProofNode(source)
	}
	verifier := resourceTestVerifier(nodes)
	if !verifier.VerifyResourceOriginKernel(9, contracts.BuiltinResourceMap, "m", "$STATE:MAP:m", flowvalue.Constant(1)) {
		t.Fatal("resource witness rejected prior branches or unrelated key")
	}
}

func resourceTestVerifier(nodes []flowcfg.Node) runtimeFactLineageVerifier {
	edges := make([]flowgraph.EdgeSet, len(nodes))
	for index := 0; index+1 < len(nodes); index++ {
		edges[index] = flowgraph.NewCFGEdgeSet(index + 1)
	}
	states := flowcfg.PropagateAbstractCFGStateTableMeasuredWithOptions(nodes, edges, flowvalue.Env{}, nil, nil, flowcfg.AbstractCFGPropagationOptions{Metrics: &flowreport.Metrics{}})
	return runtimeFactLineageVerifier{nodes: nodes, states: states, proof: &flowcertificate.SourceAuthorities{Profile: pkvalue.EngineEmueraEM}}
}

func resourceFamilyName(family contracts.BuiltinResourceFamily) string {
	switch family {
	case contracts.BuiltinResourceMap:
		return "MAP"
	case contracts.BuiltinResourceXML:
		return "XML"
	case contracts.BuiltinResourceDataTable:
		return "DT"
	case contracts.BuiltinResourceSprite:
		return "SPRITE"
	default:
		return ""
	}
}

package certificate

import (
	"crypto/sha256"
	"encoding/hex"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

type aggregateAuthority struct {
	arrays map[string]proofsource.ArrayDeclarationWitness
}

func (aggregateAuthority) CertificateReader() model.IRReader          { return model.IRReader{} }
func (aggregateAuthority) CertificateNamePolicy() pkpolicy.NamePolicy { return pkpolicy.NamePolicy{} }
func (aggregateAuthority) CertificateSyntaxPolicy() pkpolicy.SyntaxPolicy {
	return pkpolicy.SyntaxPolicy{}
}
func (a aggregateAuthority) CertificateArrayDeclaration(_, name string) (proofsource.ArrayDeclarationWitness, bool) {
	witness, ok := a.arrays[name]
	return witness, ok
}
func (aggregateAuthority) CertificateEvaluationContext(string) (string, string, bool) {
	return "", "", false
}
func (aggregateAuthority) CertificateSourceFunction(string) (pksummary.SummaryFunction, bool) {
	return pksummary.SummaryFunction{}, false
}

func aggregateDeclaration(name string, size int) proofsource.ArrayDeclarationWitness {
	source := "#DIM " + name + "," + string(rune('0'+size))
	digest := sha256.Sum256([]byte(source))
	return proofsource.ArrayDeclarationWitness{Source: source, File: "MAIN.ERB", Line: 1, Name: name, Dimension: 1, Size: size, Dimensions: []int{size}, Digest: hex.EncodeToString(digest[:])}
}

func TestNestedAggregateProofBindingRetriesLowerParentNode(t *testing.T) {
	declarations := SummaryDeclarationSource{Owner: "MAIN", Authority: aggregateAuthority{arrays: map[string]proofsource.ArrayDeclarationWitness{
		"USER_A": aggregateDeclaration("USER_A", 3), "USER_B": aggregateDeclaration("USER_B", 2),
	}}}
	state := stateReader{values: flowvalue.Env{
		"$ARRAY:USER_A:0": flowvalue.Constant(0), "$ARRAY:USER_A:1": flowvalue.Constant(0),
		"$ARRAY:USER_B:0": flowvalue.Constant(1), "$ARRAY:USER_B:1": flowvalue.Constant(1),
	}}
	const source = "SUMARRAY(USER_A,0,SUMARRAY(USER_B,0,2))"
	arena := flowir.NewExprArena()
	id, ok := flowir.ParseExprInto(arena, source)
	if !ok {
		t.Fatal("aggregate expression did not parse")
	}
	certificate := CaptureProofCertificate(flowir.ExprRef{Arena: arena, ID: id}, state, declarations, "MAIN", nil)
	certificate.Source = source
	parent := certificate.Root
	var child uint32
	for node := range certificate.aggregateSources {
		if node != parent {
			child = node
		}
	}
	if child == 0 || parent <= child {
		t.Fatalf("unexpected aggregate node order: parent=%d child=%d", parent, child)
	}
	swapCertificateNodeIDs(&certificate, parent, child)
	if certificate.Root >= parent {
		t.Fatalf("swapped parent node did not become lower: root=%d child=%d", certificate.Root, parent)
	}
	value, valid, failure := pkexpr.VerifyWithFailure(KernelProofCertificate(certificate))
	if !valid || !value.Constant() || value.Min != 0 {
		t.Fatalf("lower parent dependency was not retried: value=%+v valid=%v failure=%+v", value, valid, failure)
	}

	unprovable := CaptureProofCertificate(flowir.ExprRef{Arena: arena, ID: id}, stateReader{values: flowvalue.Env{
		"$ARRAY:USER_A:0": flowvalue.Constant(0), "$ARRAY:USER_A:1": flowvalue.Constant(0), "$ARRAY:USER_B:0": flowvalue.Constant(1),
	}}, declarations, "MAIN", nil)
	unprovable.Source = source
	value, valid, _ = pkexpr.VerifyWithFailure(KernelProofCertificate(unprovable))
	if valid || value.Constant() {
		t.Fatalf("unprovable nested dependency was accepted: value=%+v valid=%v", value, valid)
	}
}

type stateReader struct{ values flowvalue.Env }

func (s stateReader) LookupFact(key flowstate.FactKey) (flowvalue.Value, bool) {
	value, ok := s.values[key.Name]
	return value, ok
}
func (s stateReader) RangeFacts(yield func(flowstate.FactKey, flowvalue.Value) bool) {
	for key, value := range s.values {
		if !yield(flowstate.NewFactKey(key), value) {
			return
		}
	}
}
func (stateReader) IdentifierPolicy() pkpolicy.NamePolicy {
	return pkpolicy.NamePolicy{Variables: pkpolicy.NameMatchFold, Functions: pkpolicy.NameMatchFold, Labels: pkpolicy.NameMatchFold, Configured: true}
}

func swapCertificateNodeIDs(certificate *Certificate, left, right uint32) {
	certificate.Nodes[left], certificate.Nodes[right] = certificate.Nodes[right], certificate.Nodes[left]
	remap := func(id uint32) uint32 {
		switch id {
		case left:
			return right
		case right:
			return left
		default:
			return id
		}
	}
	certificate.Root = remap(certificate.Root)
	certificate.AlignmentNode = remap(certificate.AlignmentNode)
	for index := range certificate.Nodes {
		certificate.Nodes[index].left = remap(certificate.Nodes[index].left)
		certificate.Nodes[index].right = remap(certificate.Nodes[index].right)
		certificate.Nodes[index].third = remap(certificate.Nodes[index].third)
	}
	for index := range certificate.Args {
		certificate.Args[index] = remap(certificate.Args[index])
	}
	sources := make(map[uint32]string, len(certificate.aggregateSources))
	for id, source := range certificate.aggregateSources {
		sources[remap(id)] = source
	}
	certificate.aggregateSources = sources
}

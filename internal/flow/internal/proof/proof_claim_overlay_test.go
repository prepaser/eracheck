package proof

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

type abstractValue = flowvalue.Value
type abstractEnv = flowvalue.Env

func constant(value int) flowvalue.Value          { return flowvalue.Constant(value) }
func interval(min, max int) flowvalue.Value       { return flowvalue.Interval(min, max) }
func stringConstant(value string) flowvalue.Value { return flowvalue.StringConstant(value) }
func unknown() flowvalue.Value                    { return flowvalue.Unknown() }

type mapStateView struct{ values flowvalue.Env }

func (mapStateView) IdentifierPolicy() pkpolicy.NamePolicy {
	return pkpolicy.NamePolicy{Variables: pkpolicy.NameMatchFold, Functions: pkpolicy.NameMatchFold, Labels: pkpolicy.NameMatchFold, Configured: true}
}

func (v mapStateView) LookupFact(key flowstate.FactKey) (flowvalue.Value, bool) {
	return floweval.MapStateAccess(v.values).LookupFact(key)
}
func (v mapStateView) RangeFacts(yield func(flowstate.FactKey, flowvalue.Value) bool) {
	floweval.MapStateAccess(v.values).RangeFacts(yield)
}
func (v mapStateView) LookupSummary(string) (pksummary.SummaryCallCapability, bool) {
	return pksummary.SummaryCallCapability{}, false
}
func (v mapStateView) LookupSummaryEntry(string) (pksummary.SummaryCallCapability, bool) {
	return pksummary.SummaryCallCapability{}, false
}

type testOperand struct {
	arena      *flowir.Arena
	expression model.ExprID
	sourceText string
}

func newOperandIR(source string) testOperand {
	arena := flowir.NewExprArena()
	id, ok := flowir.ParseExprInto(arena, source)
	if !ok {
		panic("test expression parse failed: " + source)
	}
	return testOperand{arena: arena, expression: id, sourceText: source}
}
func (o testOperand) source() string { return o.sourceText }

type testAuthorities struct {
	witness proofsource.ArrayDeclarationWitness
	catalog *proofsource.DeclarationCatalog
}

func (testAuthorities) CertificateReader() model.IRReader          { return model.IRReader{} }
func (testAuthorities) CertificateNamePolicy() pkpolicy.NamePolicy { return pkpolicy.NamePolicy{} }
func (testAuthorities) CertificateSyntaxPolicy() pkpolicy.SyntaxPolicy {
	return pkpolicy.SyntaxPolicy{}
}
func (a testAuthorities) CertificateArrayCatalogDigest() string { return a.catalog.SourceRevision() }
func (a testAuthorities) CertificateArrayDeclaration(string, string) (proofsource.ArrayDeclarationWitness, bool) {
	return a.witness, a.witness.Name != ""
}
func (testAuthorities) CertificateEvaluationContext(string) (string, string, bool) {
	return "", "", false
}
func (testAuthorities) CertificateSourceFunction(string) (pksummary.SummaryFunction, bool) {
	return pksummary.SummaryFunction{}, false
}

type testDeclarationCatalog struct{ source string }

func (testDeclarationCatalog) FileCount() int          { return 1 }
func (testDeclarationCatalog) FileIdentity(int) string { return "MAIN.ERH" }
func (testDeclarationCatalog) FileLineCount(int) int   { return 2 }
func (r testDeclarationCatalog) FileLine(_ int, line int) proofsource.Line {
	if line == 1 {
		return proofsource.Line{ID: 2, Line: 2, Text: "@MAIN", Active: true}
	}
	return proofsource.Line{ID: 1, Line: 1, Text: r.source, Active: true}
}

func testDeclarationSourceCatalog(source string, policy pkpolicy.NamePolicy) *proofsource.DeclarationCatalog {
	return proofsource.CompileDeclarations(testDeclarationCatalog{source: source}, policy)
}

func testArrayDeclarationSource(name string, size int) flowcertificate.SummaryDeclarationSource {
	source := "#DIM " + name + "," + strconv.Itoa(size)
	digest := sha256.Sum256([]byte(source))
	witness := proofsource.ArrayDeclarationWitness{
		Source: source, File: "MAIN.ERH", Line: 1, Name: name, Dimension: 1, Size: size, Dimensions: []int{size}, Digest: hex.EncodeToString(digest[:]),
	}
	catalog := testDeclarationSourceCatalog(source, pkpolicy.NamePolicy{})
	authority, ok := catalog.IssueArrayDeclaration("", witness)
	if !ok {
		panic("array fixture has no source authority")
	}
	witness.SourceAuthority = &authority
	return flowcertificate.SummaryDeclarationSource{Authority: testAuthorities{witness: witness, catalog: catalog}}
}

func namedRangeSummaryDeclarations() flowcertificate.SummaryDeclarationSource {
	return testArrayDeclarationSource("N", 4)
}

package cfg

import (
	"strings"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func OptionalMethodTargetAbsent(node Node, runtime *flowcertificate.SourceAuthorities) bool {
	if node.Command() != "TRYCALLF" || runtime == nil || runtime.CfgAuthority == nil || runtime.Profile != pklineage.EngineEmueraEM {
		return false
	}
	target, known := runtime.NamePolicy.Normalize(pkpolicy.NameFunctions, node.TargetName())
	if !known || target == "" {
		return false
	}
	return OptionalMethodBindingRejected(node, target, runtime)
}

func OptionalMethodBindingRejected(node Node, target string, runtime *flowcertificate.SourceAuthorities) bool {
	signature, valid := runtime.CertificateCallAdmission(target)
	if !valid {
		return false
	}
	if !signature.Method {
		return true
	}
	ir := CfgNodeIR(node)
	operands := ir.CachedCallArguments().Slice()
	if flowir.IsFormCall(node.Command()) {
		_, _, arguments, ok := ir.CachedFormTarget()
		if !ok {
			return false
		}
		operands = arguments.Slice()
	}
	if len(operands) > len(signature.Kinds) {
		return true
	}
	for index, operand := range operands {
		if signature.Refs[index] || signature.Kinds[index] != pkvalue.IntegerValue {
			continue
		}
		if pklineage.OptionalLiteralStringActual(operand.Source(), runtime.NamePolicy, runtime.SyntaxPolicy) {
			return true
		}
		if _, ok := pklineage.OptionalStringActualInner(operand.Source(), runtime.NamePolicy, runtime.SyntaxPolicy); ok {
			present, known := runtime.CfgAuthority.FunctionAvailability().Resolve(pkpolicy.NameFunctions, "TOSTR")
			return known && !present
		}
	}
	return false
}

type AbsentFormCall struct {
	Target           string
	Proof            *application.FormTargetProof
	SourceHash       [32]byte
	Node             int
	FunctionIdentity string
	Shapes           []proofsource.VariableShapeCapability
}

func AbsentOptionalCallPreserves(node Node, runtime *flowcertificate.SourceAuthorities) bool {
	if !node.OptionalTargetAbsent || runtime == nil {
		return false
	}
	if form := node.AbsentFormCall; form != nil {
		return pklineage.CertifiesAbsentOptionalFormCallPreserves(node.Text(), runtime.CfgAuthority, runtime.NamePolicy, runtime.SyntaxPolicy, runtime.Profile,
			form.Target, form.Proof, form.SourceHash, form.Node, form.FunctionIdentity, form.Shapes)
	}
	shapes, ok := OptionalCallShapes(node, runtime)
	return ok && pklineage.CertifiesAbsentOptionalCallPreserves(node.Text(), runtime.CfgAuthority, runtime.NamePolicy, runtime.SyntaxPolicy,
		runtime.Profile, flowir.StatementFunctionIdentity(CfgNodeIR(node)), shapes)
}

func OptionalCallShapes(node Node, runtime *flowcertificate.SourceAuthorities) ([]proofsource.VariableShapeCapability, bool) {
	if runtime == nil {
		return nil, false
	}
	identity := flowir.StatementFunctionIdentity(CfgNodeIR(node))
	owner, ok := application.CallSiteFunctionOwner(identity, runtime.NamePolicy)
	if !ok {
		return nil, false
	}
	operands := strings.TrimLeft(node.Operands(), " \t,:")
	name := engine.SourceTargetWithPolicy(operands, runtime.NamePolicy)
	if flowir.IsFormCall(node.Command()) {
		name = pksyntax.FormName(operands, runtime.SyntaxPolicy)
	}
	if name == "" || !strings.HasPrefix(operands, name) {
		return nil, false
	}
	actuals, ok := engine.CallSiteActualParts(operands[len(name):])
	if !ok {
		return nil, false
	}
	var shapes []proofsource.VariableShapeCapability
	for _, actual := range actuals {
		if inner, ok := pklineage.OptionalStringActualInner(actual, runtime.NamePolicy, runtime.SyntaxPolicy); ok {
			actual = inner
		}
		names, valid := pkexpr.SourceExpressionIdentifiers(actual)
		if !valid {
			return nil, false
		}
		for _, name := range names {
			shape, known := runtime.CertificateVariableShape(owner, name)
			if !known {
				return nil, false
			}
			shapes = append(shapes, shape)
		}
	}
	return shapes, true
}

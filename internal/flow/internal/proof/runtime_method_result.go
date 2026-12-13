package proof

import (
	"github.com/prepaser/eracheck/internal/contracts"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func (v runtimeFactLineageVerifier) MethodCommandWrites(node flowcfg.Node, fact string) bool {
	if v.proof == nil {
		return false
	}
	if node.Command() == "SKIPDISP" {
		return fact == "RESULT"
	}
	spec, ok := flowir.LookupBuiltinSpec(node.Command())
	if !ok || spec.Kind&contracts.BuiltinMethod == 0 {
		return false
	}
	if spec.Name == "OUTPUTLOG" && v.proof.Profile == pkvalue.EngineEmueraEM {
		return fact == "RESULT"
	}
	if spec.Kind&contracts.BuiltinCommand != 0 || !spec.Foldable || spec.Writes != 0 || spec.ResourceFamily != contracts.BuiltinResourceNone || spec.ExactResult.Arity != contracts.BuiltinResultNoArity {
		return false
	}
	available := spec.EmueraEM || spec.Emuera1824
	switch v.proof.Profile {
	case pkvalue.EngineEmueraEM:
		available = spec.EmueraEM
	case pkvalue.EngineEmuera1824:
		available = spec.Emuera1824
	}
	if !available {
		return false
	}
	return spec.Return == contracts.BuiltinNumeric && fact == "RESULT" || spec.Return == contracts.BuiltinString && fact == "RESULTS"
}

func (v runtimeFactLineageVerifier) VerifyMethodCommandOrigin(node flowcfg.Node, fact string, value flowvalue.Value) bool {
	if v.proof == nil || (fact != "RESULT" && fact != "RESULTS") {
		return false
	}
	ir := flowcfg.CfgNodeIR(node)
	return pklineage.VerifyRuntimeFact(pklineage.RuntimeFactWitness{
		Kind: pklineage.RuntimeFactMethodResult, Source: v.proof.Source(ir), Fact: fact,
		Value: flowcertificate.KernelProofValue(value), NamePolicy: v.proof.NamePolicy,
		SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile,
	})
}

func (v runtimeFactLineageVerifier) VerifyBuiltinOutputZeroOrigin(node flowcfg.Node, fact string, value flowvalue.Value) bool {
	if v.proof == nil || v.proof.CfgAuthority == nil || fact != "RESULT" || !value.IsConstant() || value.Min != 0 {
		return false
	}
	ir := flowcfg.CfgNodeIR(node)
	owner := v.proof.Evidence.Owner(model.StatementID(ir.Index()))
	return pklineage.AuthenticatedBuiltinOutput(v.proof.CfgAuthority, owner, uint64(ir.Index()), v.proof.Source(ir), "DT_SELECT") == pklineage.BuiltinOutputResultZero
}

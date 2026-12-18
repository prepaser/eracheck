package proof

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	character "github.com/prepaser/eracheck/internal/proofkernel/character"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	"math"
	"slices"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func (v runtimeFactLineageVerifier) CharacterDataFactDeclaration(at int, fact string) (proofsource.ArrayDeclarationWitness, bool) {
	policy := v.CharacterDataNamePolicy()
	name, coordinates, ok := floweval.CharacterDataFactCoordinates(fact, policy)
	if !ok || v.proof == nil || at < 0 || at >= len(v.nodes) {
		return proofsource.ArrayDeclarationWitness{}, false
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(v.nodes[at]).Index())
	owner := v.proof.Evidence.Owner(statement)
	declaration, ok := v.proof.SummaryArrayDeclaration(owner, name)
	if !ok || !declaration.CharacterData || len(coordinates) != len(declaration.Dimensions)+1 ||
		!proofsource.CertifiesArrayAggregateDeclaration(declaration, policy) {
		return proofsource.ArrayDeclarationWitness{}, false
	}
	return declaration, true
}

func (v runtimeFactLineageVerifier) CharacterDataFactAtStatement(ir flowir.Statement, fact string) bool {
	policy := v.CharacterDataNamePolicy()
	name, coordinates, ok := floweval.CharacterDataFactCoordinates(fact, policy)
	if !ok || v.proof == nil {
		return false
	}
	owner := v.proof.Evidence.Owner(model.StatementID(ir.Index()))
	declaration, ok := v.proof.SummaryArrayDeclaration(owner, name)
	return ok && declaration.CharacterData && len(coordinates) == len(declaration.Dimensions)+1 &&
		proofsource.CertifiesArrayAggregateDeclaration(declaration, policy)
}

func (v runtimeFactLineageVerifier) CharacterDataFactMissingSelector(at int, fact string) bool {
	if v.proof == nil || at < 0 || at >= len(v.nodes) {
		return false
	}
	base, array := floweval.RuntimeFactArrayBase(fact)
	if !array {
		base = fact
	}
	owner := v.proof.Evidence.Owner(model.StatementID(flowcfg.CfgNodeIR(v.nodes[at]).Index()))
	declaration, declared := v.proof.SummaryArrayDeclaration(owner, base)
	if !declared || !declaration.CharacterData {
		return false
	}
	_, coordinates, valid := floweval.CharacterDataFactCoordinates(fact, v.CharacterDataNamePolicy())
	return !valid || len(coordinates) != len(declaration.Dimensions)+1
}

func (v runtimeFactLineageVerifier) CharacterDataNamePolicy() pkpolicy.NamePolicy {
	if v.proof != nil {
		return v.proof.NamePolicy
	}
	return pkpolicy.NamePolicy{}
}

func (v runtimeFactLineageVerifier) CharacterDataElementLineageWitness(
	at int,
	fact string,
	value flowvalue.Value,
	declaration proofsource.ArrayDeclarationWitness,
	cfg graph.CFGCertificate,
	transitions []pklineage.RuntimeFactTransition,
	countTemplate *pklineage.RuntimeFactLineageWitness,
) (pklineage.RuntimeFactLineageWitness, bool) {
	if !value.IsConstant() || value.Proof == flowvalue.AbstractUnknownProof {
		return pklineage.RuntimeFactLineageWitness{}, false
	}
	transitions = slices.Clone(transitions)
	for index := range transitions {
		transition := &transitions[index]
		origin := transition.Node
		if transition.Witness.Kind != pklineage.RuntimeFactDirectAssignment || !floweval.CharacterDataFactNameEqual(transition.Witness.Fact, fact, v.CharacterDataNamePolicy()) {
			continue
		}
		originCount, ok := v.CharacterDataCountLineage(origin, countTemplate)
		if !ok {
			return pklineage.RuntimeFactLineageWitness{}, false
		}
		useCount, ok := v.CharacterDataCountLineage(at, countTemplate)
		if !ok {
			return pklineage.RuntimeFactLineageWitness{}, false
		}
		var disjointWrites []pklineage.RuntimeCharacterArrayWritePreservationWitness
		for _, candidate := range transitions {
			if candidate.CharacterDataPreservation == nil || candidate.CharacterDataPreservation.FactDeclaration == nil ||
				!candidate.CharacterDataPreservation.FactDeclaration.CharacterData ||
				v.CharacterDataNamePolicy().Equal(pkpolicy.NameVariables, candidate.CharacterDataPreservation.Declaration.Name, candidate.CharacterDataPreservation.FactDeclaration.Name) {
				continue
			}
			disjointWrites = append(disjointWrites, *candidate.CharacterDataPreservation)
		}
		transition.Witness.CharacterDataElement = &pklineage.RuntimeCharacterArrayElementWitness{
			CFG: cfg, OriginNode: origin, UseNode: at, Fact: fact, Value: transition.Witness.Value,
			Declaration: declaration, CharacterCountAtOrigin: originCount, CharacterCountAtUse: useCount,
			DisjointWrites: disjointWrites,
		}
	}
	return pklineage.RuntimeFactLineageWitness{
		CFG: cfg, Node: at, Fact: fact, Value: flowcertificate.KernelProofValue(value), Transitions: transitions,
	}, true
}

func (v runtimeFactLineageVerifier) CharacterDataWritePreservations(
	at int,
	fact string,
	cfg graph.CFGCertificate,
	transitions []pklineage.RuntimeFactTransition,
	countTemplate *pklineage.RuntimeFactLineageWitness,
) []pklineage.RuntimeFactTransition {
	var indexes []int
	if v.lineage != nil && v.lineage.characterWritesIndexed {
		indexes = v.lineage.characterWrites
	} else {
		for index := range v.nodes {
			if _, _, _, _, ok := v.CharacterDataArrayWrite(index); ok {
				indexes = append(indexes, index)
			}
		}
		if v.lineage != nil {
			v.lineage.characterWrites = indexes
			v.lineage.characterWritesIndexed = true
		}
	}
	return v.preserveCharacterWrites(at, fact, cfg, transitions, countTemplate, indexes)
}

func (v runtimeFactLineageVerifier) preserveCharacterWrites(at int, fact string, cfg graph.CFGCertificate, transitions []pklineage.RuntimeFactTransition, countTemplate *pklineage.RuntimeFactLineageWitness, indexes []int) []pklineage.RuntimeFactTransition {
	if len(indexes) == 0 {
		return transitions
	}
	policy := v.CharacterDataNamePolicy()
	base, coordinates, exactArrayFact := floweval.CharacterDataFactCoordinates(fact, policy)
	charCount := policy.Equal(pkpolicy.NameVariables, fact, "CHARANUM")
	var shape proofsource.VariableShapeCapability
	var factDecl *proofsource.ArrayDeclarationWitness
	if !charCount {
		statement := model.StatementID(flowcfg.CfgNodeIR(v.nodes[at]).Index())
		owner := v.proof.Evidence.Owner(statement)
		if exactArrayFact {
			if decl, found := v.proof.SummaryArrayDeclaration(owner, base); found {
				factDecl = &decl
			}
		} else {
			var found bool
			shape, found = v.proof.CertificateVariableShape(owner, fact)
			if !found || !shape.IsNumericScalar() && !shape.IsStringScalar() {
				return transitions
			}
			base = fact
		}
	}
	cloned := false
	for _, index := range indexes {
		writeFact, declaration, source, _, ok := v.CharacterDataArrayWrite(index)
		if !ok {
			continue
		}
		if !charCount {
			writeBase, _, _ := floweval.CharacterDataFactCoordinates(writeFact, policy)
			if base == writeBase && floweval.SlicesEqualInts(coordinates, floweval.CharacterDataFactCoords(writeFact, policy)) {
				continue
			}
		}
		preservation := pklineage.RuntimeCharacterArrayWritePreservationWitness{
			CFG: cfg, Node: index, Source: source, Declaration: declaration,
		}
		if !charCount {
			if countTemplate == nil {
				countTemplate = v.CharacterDataCountTemplate(cfg)
			}
			count, valid := v.CharacterDataCountLineage(index, countTemplate)
			if !valid {
				continue
			}
			preservation.CharacterCount = &count
			preservation.FactShape = shape
			if !policy.Equal(pkpolicy.NameVariables, base, declaration.Name) {
				preservation.FactDeclaration = factDecl
			}
		}
		transition := pklineage.RuntimeFactTransition{
			Node: index, CharacterDataPreservation: &preservation,
		}
		if !cloned {
			transitions = slices.Clone(transitions)
			cloned = true
		}
		transitions = floweval.ReplaceRuntimeFactTransition(transitions, transition)
	}
	return transitions
}

func (v runtimeFactLineageVerifier) CharacterDataCountTransitions(
	transitions []pklineage.RuntimeFactTransition,
) []pklineage.RuntimeFactTransition {
	if v.proof == nil {
		return transitions
	}
	for index, node := range v.nodes {
		source := v.proof.Source(flowcfg.CfgNodeIR(node))
		switch node.Command() {
		case "DELALLCHARA":
			transitions = floweval.ReplaceRuntimeFactTransition(transitions, pklineage.RuntimeFactTransition{
				Node: index,
				Witness: pklineage.RuntimeFactWitness{
					Kind: pklineage.RuntimeFactCharacterReset, Source: source,
					Fact: "CHARANUM", Value: pkvalue.Constant(0), NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy,
				},
			})
		case "ADDVOIDCHARA":
			state, reached := v.states.Reader(index)
			if !reached {
				continue
			}
			previous, found := state.LookupFact(flowstate.NewFactKey("CHARANUM"))
			if !found || !previous.IsConstant() || previous.Proof == flowvalue.AbstractUnknownProof ||
				previous.Min < 0 || previous.Min == math.MaxInt {
				continue
			}
			transitions = floweval.ReplaceRuntimeFactTransition(transitions, pklineage.RuntimeFactTransition{
				Node: index,
				Witness: pklineage.RuntimeFactWitness{
					Kind: pklineage.RuntimeFactCharacterAdd, Source: source, Fact: "CHARANUM",
					Command: "ADDVOIDCHARA", Previous: flowcertificate.KernelProofValue(previous),
					Value: pkvalue.Constant(previous.Min + 1), NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy,
				},
			})
		case "ADDCHARA", "ADDSPCHARA":
			state, reached := v.states.Reader(index)
			if !reached {
				continue
			}
			previous, found := state.LookupFact(flowstate.NewFactKey("CHARANUM"))
			if !found || !previous.IsConstant() || previous.Proof == flowvalue.AbstractUnknownProof || previous.Min < 0 {
				continue
			}
			ir := flowcfg.CfgNodeIR(node)
			if ir.Model == nil {
				continue
			}
			record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index()))
			if record == nil {
				continue
			}
			ids, exact := flowcertificate.RuntimeCharacterIDs(ir.Model.Reader, *record)
			if !exact || len(ids) == 0 || proofsource.VerifyCharacterEffect(proofsource.CharacterEffectWitness{
				Source: source, Command: node.Command(), IDs: ids, Catalog: v.proof.Catalog,
			}) != proofsource.CharacterEffectCertified {
				continue
			}
			if previous.Min > int(^uint(0)>>1)-len(ids) {
				continue
			}
			next := character.CharacterCountWitness{
				Source: source, Previous: flowcertificate.KernelProofValue(previous),
				Value: pkvalue.Constant(previous.Min + len(ids)), Catalog: v.proof.Catalog,
			}
			if !character.VerifyCharacterCount(next) {
				continue
			}
			transitions = floweval.ReplaceRuntimeFactTransition(transitions, pklineage.RuntimeFactTransition{
				Node: index,
				Witness: pklineage.RuntimeFactWitness{
					Kind: pklineage.RuntimeFactCharacterAdd, Source: source, Fact: "CHARANUM",
					Command: node.Command(), IDs: ids, Previous: next.Previous, Value: next.Value, Catalog: next.Catalog, NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy,
				},
			})
		}
	}
	return transitions
}

func (v runtimeFactLineageVerifier) CharacterDataArrayWrite(index int) (string, proofsource.ArrayDeclarationWitness, string, string, bool) {
	if index < 0 || index >= len(v.nodes) || v.proof == nil {
		return "", proofsource.ArrayDeclarationWitness{}, "", "", false
	}
	ir := flowcfg.CfgNodeIR(v.nodes[index])
	assignment, ok := ir.CachedAssignment()
	if !ok || assignment.Operator != "=" && assignment.Operator != "'=" || !assignment.Target.Parsed || assignment.Target.Arena == nil {
		return "", proofsource.ArrayDeclarationWitness{}, "", "", false
	}
	node, ok := assignment.Target.Node()
	if !ok || node.Kind != model.ExprArray || node.Count == 0 {
		return "", proofsource.ArrayDeclarationWitness{}, "", "", false
	}
	policy := v.CharacterDataNamePolicy()
	name, nameOK := policy.Normalize(pkpolicy.NameVariables, assignment.Target.Arena.SymbolValue(node.Symbol()))
	if !nameOK || name == "" {
		return "", proofsource.ArrayDeclarationWitness{}, "", "", false
	}
	statement := model.StatementID(ir.Index())
	owner := v.proof.Evidence.Owner(statement)
	declaration, ok := v.proof.SummaryArrayDeclaration(owner, name)
	if !ok || !declaration.CharacterData || int(node.Count) != len(declaration.Dimensions)+1 {
		return "", proofsource.ArrayDeclarationWitness{}, "", "", false
	}
	for axis := range int(node.Count) {
		index := assignment.Target.Arena.ArgumentAt(int(node.Left) + axis)
		if !assignment.Target.Arena.Contains(index) || assignment.Target.Arena.NodeAt(index).Kind != model.ExprInteger {
			return "", proofsource.ArrayDeclarationWitness{}, "", "", false
		}
	}
	target := name + floweval.LiteralArrayTargetSuffix(assignment.Target)
	return flowvalue.AbstractArrayPrefix + target, declaration, v.proof.Source(ir), target, true
}

func (v runtimeFactLineageVerifier) CharacterDataElementAssignmentTransition(index int, fact string) (pklineage.RuntimeFactTransition, bool) {
	policy := v.CharacterDataNamePolicy()
	name, _, exactArrayFact := floweval.CharacterDataFactCoordinates(fact, policy)
	if !exactArrayFact || index < 0 || index >= len(v.nodes) {
		return pklineage.RuntimeFactTransition{}, false
	}
	assignment, ok := flowcfg.CfgNodeIR(v.nodes[index]).CachedAssignment()
	if !ok || assignment.Operator != "=" || !assignment.Target.Parsed || assignment.Target.Arena == nil {
		return pklineage.RuntimeFactTransition{}, false
	}
	targetNode, ok := assignment.Target.Node()
	if !ok || targetNode.Kind != model.ExprArray || targetNode.Count == 0 {
		return pklineage.RuntimeFactTransition{}, false
	}
	targetName, targetNameOK := policy.Normalize(pkpolicy.NameVariables, assignment.Target.Arena.SymbolValue(targetNode.Symbol()))
	if !targetNameOK || targetName != name {
		return pklineage.RuntimeFactTransition{}, false
	}
	writeFact, _, source, target, ok := v.CharacterDataArrayWrite(index)
	if !ok || !floweval.CharacterDataFactNameEqual(writeFact, fact, policy) {
		return pklineage.RuntimeFactTransition{}, false
	}
	if !assignment.Value.Parsed || assignment.Value.Arena == nil {
		return pklineage.RuntimeFactTransition{}, false
	}
	value := floweval.EvalAbstractID(assignment.Value.Arena, assignment.Value.Expression, nil)
	if !value.IsConstant() || value.Proof == flowvalue.AbstractUnknownProof {
		return pklineage.RuntimeFactTransition{}, false
	}
	return pklineage.RuntimeFactTransition{Node: index, Witness: pklineage.RuntimeFactWitness{
		Kind: pklineage.RuntimeFactDirectAssignment, Source: source, Fact: fact,
		Value: flowcertificate.KernelProofValue(value), Target: target, NamePolicy: policy, SyntaxPolicy: v.proof.SyntaxPolicy,
	}}, true
}

func (v runtimeFactLineageVerifier) CharacterDataCountTemplate(cfg graph.CFGCertificate) *pklineage.RuntimeFactLineageWitness {
	transitions := v.RuntimeFactLineageTransitions("CHARANUM")
	transitions = v.CharacterDataCountTransitions(transitions)
	transitions = v.CharacterDataWritePreservations(0, "CHARANUM", cfg, transitions, nil)
	return &pklineage.RuntimeFactLineageWitness{CFG: cfg, Fact: "CHARANUM", Transitions: transitions}
}

func (v runtimeFactLineageVerifier) CharacterDataCountLineage(
	at int,
	template *pklineage.RuntimeFactLineageWitness,
) (pklineage.RuntimeFactLineageWitness, bool) {
	if template == nil || template.Fact != "CHARANUM" || at < 0 || at >= len(v.nodes) {
		return pklineage.RuntimeFactLineageWitness{}, false
	}
	state, reached := v.states.Reader(at)
	if !reached {
		return pklineage.RuntimeFactLineageWitness{}, false
	}
	value, found := state.LookupFact(flowstate.NewFactKey("CHARANUM"))
	if !found || !value.IsConstant() || value.Proof == flowvalue.AbstractUnknownProof || value.Min < 0 {
		return pklineage.RuntimeFactLineageWitness{}, false
	}
	witness := *template
	witness.Node = at
	witness.Value = flowcertificate.KernelProofValue(value)
	return witness, true
}

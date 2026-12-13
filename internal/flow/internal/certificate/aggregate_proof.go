package certificate

import (
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func kernelAggregateWitness(
	certificate Certificate,
	expression pkexpr.ExprCertificate,
	id uint32,
	source string,
) (pkclaims.ArrayAggregateWitness, bool) {
	if certificate.SummaryDeclarations.Authority == nil || id == 0 || int(id) >= len(certificate.Nodes) {
		return pkclaims.ArrayAggregateWitness{}, false
	}
	node := certificate.Nodes[id]
	if node.Kind != ProofCertificateCall || !AggregateName(node.Symbol) {
		return pkclaims.ArrayAggregateWitness{}, false
	}
	args := certificateNodeArguments(certificate, node)
	if len(args) < 1 || len(args) > 3 || int(args[0]) >= len(expression.Nodes) {
		return pkclaims.ArrayAggregateWitness{}, false
	}
	arrayNode := expression.Nodes[args[0]]
	if (arrayNode.Kind != pkexpr.ExprFact && arrayNode.Kind != pkexpr.ExprArray) || arrayNode.Symbol == "" {
		return pkclaims.ArrayAggregateWitness{}, false
	}
	arrayName, nameOK := certificate.NamePolicy.Normalize(pkpolicy.NameVariables, arrayNode.Symbol)
	if !nameOK || arrayName == "" {
		return pkclaims.ArrayAggregateWitness{}, false
	}
	declaration, ok := certificate.SummaryDeclarations.Lookup(arrayName)
	if !ok || declaration.Size <= 0 || !proofsource.CertifiesArrayAggregateDeclaration(declaration, certificate.NamePolicy) {
		return pkclaims.ArrayAggregateWitness{}, false
	}
	characterData := declaration.CharacterData
	kind, axis, ok := AggregateOperationForFlow(node.Symbol)
	if !ok || !AggregateShapeSupported(kind, axis, AggregateArrayDeclaration{
		Name: declaration.Name, Dimensions: declaration.Dimensions, CharacterData: characterData,
	}) {
		return pkclaims.ArrayAggregateWitness{}, false
	}
	coordinates, selectors, ok := aggregateCertificateSelectors(expression, args[0], arrayNode)
	if !ok || !AggregateSelectorShape(axis, AggregateArrayDeclaration{
		Dimensions: declaration.Dimensions, CharacterData: characterData,
	}, len(coordinates)) {
		return pkclaims.ArrayAggregateWitness{}, false
	}
	limit := declaration.Dimensions[len(declaration.Dimensions)-1]
	var characterCount *pkexpr.ExprCertificate
	characterCountValue := -1
	if characterData {
		fact, found := certificate.State.LookupFact(flowstate.NewFactKey("CHARANUM"))
		if !found || !fact.IsConstant() || fact.Proof == flowvalue.AbstractUnknownProof || fact.Min < 0 {
			return pkclaims.ArrayAggregateWitness{}, false
		}
		characterCount = aggregateCharacterCountCertificate(certificate.State, fact)
		if characterCount == nil || !AggregateCoordinatesInRange(axis, AggregateArrayDeclaration{
			Dimensions: declaration.Dimensions, CharacterData: true,
		}, coordinates, fact.Min) {
			return pkclaims.ArrayAggregateWitness{}, false
		}
		characterCountValue = fact.Min
	}
	if axis == AggregateCharacterAxis {
		if characterCount == nil {
			return pkclaims.ArrayAggregateWitness{}, false
		}
		limit = characterCountValue
	}
	start, startCert, ok := aggregateCertificateBound(expression, args, 1, 0)
	if !ok {
		return pkclaims.ArrayAggregateWitness{}, false
	}
	end, endCert, ok := aggregateCertificateBound(expression, args, 2, limit)
	if !ok || start < 0 || end < start || end > limit || end-start > MaxAggregateElements ||
		axis == AggregateCharacterAxis && start >= limit || start == end && kind != AggregateSum {
		return pkclaims.ArrayAggregateWitness{}, false
	}
	value, ok := AggregateFacts(certificate.State, arrayName, kind, start, end, coordinates, axis, certificate.NamePolicy)
	if !ok {
		return pkclaims.ArrayAggregateWitness{}, false
	}
	expression.Root = id
	expression.Source = source
	expression.AggregateProofs = nil
	elements := make(map[string]pkexpr.ExprCertificate, end-start)
	facts := KernelProofFacts{State: certificate.State}
	for index := start; index < end; index++ {
		factName := aggregateFactKey(arrayName, coordinates, index, axis, certificate.NamePolicy)
		fact, found := certificate.State.LookupFact(flowstate.NewFactKey(factName))
		if !found || !fact.IsConstant() || fact.Proof == flowvalue.AbstractUnknownProof {
			return pkclaims.ArrayAggregateWitness{}, false
		}
		elements[factName] = pkexpr.ExprCertificate{
			Nodes: []pkexpr.ExprNode{{}, {Kind: pkexpr.ExprFact, Provenance: pkexpr.MutableFactProvenance,
				Symbol: factName, Value: KernelProofValue(fact), Auth: ProofFactAuthentication(fact), Present: true}},
			Root: 1, Facts: facts,
		}
	}
	witness := pkclaims.ArrayAggregateWitness{
		Expression: expression, CallNode: id, CallName: node.Symbol, Array: arrayName,
		Kind: kernelAggregateKind(kind), Axis: kernelAggregateAxis(axis), CharacterData: characterData,
		Start: start, End: end, Selectors: selectors, CharacterCount: characterCount,
		Declaration: declaration, Elements: elements, Result: KernelProofValue(value),
	}
	if startCert != nil {
		witness.StartValue = startCert
	}
	if endCert != nil {
		witness.EndValue = endCert
	}
	_, valid := pkclaims.VerifyArrayAggregate(witness)
	return witness, valid
}

func aggregateCertificateSelectors(expression pkexpr.ExprCertificate, arrayID uint32, array pkexpr.ExprNode) ([]int, []pkexpr.ExprCertificate, bool) {
	if array.Kind == pkexpr.ExprFact {
		return nil, nil, true
	}
	if int(array.First)+int(array.Count) > len(expression.Args) {
		return nil, nil, false
	}
	coordinates := make([]int, 0, array.Count)
	selectors := make([]pkexpr.ExprCertificate, 0, array.Count)
	for _, id := range expression.Args[array.First : array.First+array.Count] {
		certificate, value, ok := aggregateCertificateExpression(expression, id)
		if !ok || !value.Constant() {
			return nil, nil, false
		}
		coordinates = append(coordinates, value.Min)
		selectors = append(selectors, certificate)
	}
	if len(selectors) != int(array.Count) || arrayID == 0 {
		return nil, nil, false
	}
	return coordinates, selectors, true
}

func aggregateCertificateBound(expression pkexpr.ExprCertificate, args []uint32, index, omitted int) (int, *pkexpr.ExprCertificate, bool) {
	if index >= len(args) {
		return omitted, nil, true
	}
	certificate, value, ok := aggregateCertificateExpression(expression, args[index])
	if !ok || !value.Constant() {
		return 0, nil, false
	}
	return value.Min, &certificate, true
}

func aggregateCertificateExpression(expression pkexpr.ExprCertificate, root uint32) (pkexpr.ExprCertificate, pkvalue.Value, bool) {
	if root == 0 || int(root) >= len(expression.Nodes) {
		return pkexpr.ExprCertificate{}, pkvalue.Unknown(), false
	}
	certificate := expression
	if certificate.Source != "" && certificate.SourceRoot == 0 {
		certificate.SourceRoot = certificate.Root
	}
	certificate.Root = root
	value, ok := pkexpr.Verify(certificate)
	return certificate, value, ok
}

func aggregateCharacterCountCertificate(state flowstate.Reader, value flowvalue.Value) *pkexpr.ExprCertificate {
	if state == nil || !value.IsConstant() || value.Proof == flowvalue.AbstractUnknownProof {
		return nil
	}
	return &pkexpr.ExprCertificate{
		Nodes: []pkexpr.ExprNode{{}, {Kind: pkexpr.ExprFact, Provenance: pkexpr.MutableFactProvenance,
			Symbol: "CHARANUM", Value: KernelProofValue(value), Auth: ProofFactAuthentication(value), Present: true}},
		Root: 1, Facts: KernelProofFacts{State: state},
	}
}

func kernelAggregateAxis(axis aggregateAxis) pkclaims.ArrayAggregateAxis {
	if axis == AggregateCharacterAxis {
		return pkclaims.ArrayAggregateCharacterAxis
	}
	return pkclaims.ArrayAggregateLastAxis
}

func kernelAggregateKind(kind aggregateKindValue) pkclaims.ArrayAggregateKind {
	switch kind {
	case AggregateSum:
		return pkclaims.ArrayAggregateSum
	case aggregateMax:
		return pkclaims.ArrayAggregateMax
	default:
		return pkclaims.ArrayAggregateMin
	}
}

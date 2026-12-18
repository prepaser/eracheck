package lineage

import (
	"fmt"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

type effectScope struct {
	authority *CFGAuthority
	identity  string
	names     NamePolicy
}

func statementEffectScope(w RuntimeStatementPreservationWitness) effectScope {
	return effectScope{w.Authority, w.functionIdentity, w.NamePolicy}
}

func runtimeEffectOverlap(effects uint64, fact string, scope effectScope) bool {
	if engine.SummaryPreservationEffectOverlap(effects, fact) {
		return true
	}
	location := storage.ParseFact(fact)
	if effects&summaryEffectCharacter == 0 || !location.Array || !location.Indexed {
		return false
	}
	if contract, ok := contracts.SystemVariable(location.Base); ok && contract.Modeled && contract.EmueraEM && contract.Emuera1824 && scope.names.Equal(NameVariables, location.Base, contract.Name) {
		return contract.Storage == contracts.VariableCharacter
	}
	authority := scope.authority
	if authority == nil || !authority.Valid() || authority.PolicyRevision() != scope.names.Revision() {
		return true
	}
	owner, ok := callSiteFunctionOwner(scope.identity, scope.names)
	if !ok {
		return true
	}
	catalog := authority.Catalog()
	if catalog == nil || !catalog.HasPrivateSnapshot() && !catalog.SnapshotCurrent() {
		return true
	}
	snapshot, ok := catalog.InspectFunctionSnapshot(owner)
	if !ok || !snapshot.Valid() {
		return true
	}
	header := snapshot.Header()
	if scope.identity != fmt.Sprintf("%s:%d:%s", snapshot.Identity(), header.Line, strings.TrimSpace(header.Text)) {
		return true
	}
	base := location.Base
	if local, qualifiedOwner, qualified := storage.SplitQualifiedLocal(base); qualified {
		normalized, valid := scope.names.Normalize(NameFunctions, qualifiedOwner)
		if !valid || !scope.names.Equal(NameFunctions, normalized, owner) {
			return true
		}
		base = local
	}
	declarations := catalog.SourceDeclarations(proofsource.DeclarationArray, owner, base)
	if len(declarations) == 0 {
		declarations = catalog.SourceDeclarations(proofsource.DeclarationArray, "", base)
	}
	if len(declarations) != 1 || declarations[0].Ambiguous {
		return true
	}
	if declarations[0].CharacterData {
		return true
	}
	shapes, ok := authority.VariableShapes()
	if !ok {
		return true
	}
	shape, known := shapes.LookupAt(owner, base, scope.identity)
	return !known || !shape.ValidFor(owner, base, scope.names.Revision(), authority.SyntaxPolicy().Revision(), authority.Profile())
}

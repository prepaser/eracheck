package lineage

import (
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

type RuntimeCharacterArrayElementWitness struct {
	CFG                    CFGCertificate
	OriginNode, UseNode    int
	Fact                   string
	Value                  Value
	Declaration            proofsource.ArrayDeclarationWitness
	CharacterCountAtOrigin RuntimeFactLineageWitness
	CharacterCountAtUse    RuntimeFactLineageWitness
	DisjointWrites         []RuntimeCharacterArrayWritePreservationWitness
}

type RuntimeCharacterArrayWritePreservationWitness struct {
	CFG             CFGCertificate
	Node            int
	Source          string
	Declaration     proofsource.ArrayDeclarationWitness
	CharacterCount  *RuntimeFactLineageWitness
	FactDeclaration *proofsource.ArrayDeclarationWitness
	FactShape       proofsource.VariableShapeCapability
}

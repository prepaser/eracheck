package engine

import (
	"fmt"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	value "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func normalCompletionRandomSelector(function SummaryFunction) bool {
	if !function.RequireSourceDeclarations || function.Context == nil || normalCompletionFormalBase(function, "RAND") {
		return false
	}
	spec, ok := contracts.SystemVariable("RAND")
	if !ok || spec.Value != contracts.VariableInteger || spec.Storage != contracts.VariableEngine || spec.Rank != 1 {
		return false
	}
	switch function.Profile {
	case value.EngineCommon:
		if !spec.EmueraEM || !spec.Emuera1824 {
			return false
		}
	case value.EngineEmueraEM:
		if !spec.EmueraEM {
			return false
		}
	case value.EngineEmuera1824:
		if !spec.Emuera1824 {
			return false
		}
	default:
		return false
	}
	catalog := function.Context.SourceCatalog()
	if catalog == nil || !catalog.HasPrivateSnapshot() && !catalog.SnapshotCurrent() {
		return false
	}
	snapshot, ok := catalog.InspectFunctionSnapshot(function.Name)
	if !ok || !snapshot.Valid() || function.DefinitionIdentity != fmt.Sprintf("%s:%d", snapshot.Identity(), snapshot.Header().Line) {
		return false
	}
	declarations, complete := summaryFunctionSourceDeclarations(function)
	if !complete {
		return false
	}
	for _, declaration := range declarations {
		if summaryDeclarationName(declaration.Source, function.NamePolicy) == "RAND" {
			return false
		}
	}
	for _, declaration := range function.GlobalDeclarations {
		if summaryDeclarationName(declaration.Source, function.NamePolicy) == "RAND" {
			return false
		}
	}
	return len(catalog.SourceDeclarations(source.DeclarationArray, function.Name, "RAND")) == 0 && len(catalog.SourceDeclarations(source.DeclarationArray, "", "RAND")) == 0 && len(catalog.CurrentGlobalDeclarations(map[string]bool{"RAND": true})) == 0 && snapshot.Valid() && function.Context.SourceCatalog() == catalog && (catalog.HasPrivateSnapshot() || catalog.SnapshotCurrent())
}

func normalCompletionLocalScalar(function SummaryFunction, name string) bool {
	if normalCompletionFormalBase(function, name) {
		return false
	}
	declarations, complete := summaryFunctionSourceDeclarations(function)
	if !complete {
		return false
	}
	found := false
	for _, declaration := range declarations {
		parsed, ok := normalCompletionDeclarationWithPolicy(declaration.Source, function.NamePolicy, function.Profile, function.SyntaxPolicy)
		if parsed.name != name {
			continue
		}
		if found || !ok || parsed.global || parsed.constant || parsed.ref || parsed.array || parsed.kind != value.IntegerValue {
			return false
		}
		found = true
	}
	return found
}

func normalCompletionGlobalScalar(function SummaryFunction, name string) bool {
	if normalCompletionFormalBase(function, name) || !function.RequireSourceDeclarations || function.Context == nil {
		return false
	}
	catalog := function.Context.SourceCatalog()
	if catalog == nil || !catalog.HasPrivateSnapshot() && !catalog.SnapshotCurrent() {
		return false
	}
	snapshot, ok := catalog.InspectFunctionSnapshot(function.Name)
	if !ok || !snapshot.Valid() || function.DefinitionIdentity != fmt.Sprintf("%s:%d", snapshot.Identity(), snapshot.Header().Line) {
		return false
	}
	for _, declaration := range catalog.SourceDeclarations(source.DeclarationArray, function.Name, name) {
		parsed, valid := normalCompletionDeclarationWithPolicy(declaration.Source, function.NamePolicy, function.Profile, function.SyntaxPolicy)
		if !valid || !parsed.global {
			return false
		}
	}
	declarations, complete := summaryFunctionSourceDeclarations(function)
	if !complete {
		return false
	}
	for _, declaration := range declarations {
		parsed, valid := normalCompletionDeclarationWithPolicy(declaration.Source, function.NamePolicy, function.Profile, function.SyntaxPolicy)
		if parsed.name == name && (!valid || !parsed.global) {
			return false
		}
	}
	found := false
	for _, declaration := range function.GlobalDeclarations {
		parsed, valid := normalCompletionDeclarationWithPolicy(declaration.Source, function.NamePolicy, function.Profile, function.SyntaxPolicy)
		if parsed.name != name {
			continue
		}
		if found || !valid || parsed.constant || parsed.ref || parsed.array || parsed.kind != value.IntegerValue ||
			!summaryNumericGlobalSource(declaration.Source) || declaration.SourceAuthority == nil ||
			!declaration.SourceAuthority.BelongsTo(catalog) || !declaration.SourceAuthority.Valid(declaration) {
			return false
		}
		found = true
	}
	return found && snapshot.Valid() && function.Context.SourceCatalog() == catalog &&
		(catalog.HasPrivateSnapshot() || catalog.SnapshotCurrent())
}

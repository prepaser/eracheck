package engine

import (
	evidence "github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"

	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"

	"fmt"
	"strings"
	"unicode"

	"github.com/prepaser/eracheck/internal/proofkernel/source"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	value "github.com/prepaser/eracheck/internal/proofkernel/value"
)

// CurrentCallee resolves a call target to its source definition and authenticated revision.
// Published summary revisions include imported dependencies; otherwise the catalog definition supplies the revision.
func CurrentCallee(a *graph.CFGAuthority, name string) (SummaryFunction, source.Revision, bool) {
	if a == nil || a.Context() == nil || !a.Valid() {
		return SummaryFunction{}, source.Revision{}, false
	}
	normalized, ok := a.Context().NamePolicy().Normalize(policy2.NameFunctions, name)
	if !ok || normalized == "" {
		return SummaryFunction{}, source.Revision{}, false
	}
	if available, known := a.Resolve(policy2.NameFunctions, normalized); !known || !available {
		return SummaryFunction{}, source.Revision{}, false
	}
	function, ok := CurrentSourceFunction(a, normalized)
	if !ok {
		return SummaryFunction{}, source.Revision{}, false
	}
	if proof, found := a.CertifiedSummaryProof(normalized); found {
		function.Debug = proof.Debug()
		return function, source.Revision{Identity: proof.Identity(), SHA256: proof.SourceSHA256()}, true
	}
	revision := SummaryFunctionRevision(function)
	return function, revision, revision.Valid()
}

// CurrentStatementSource verifies one command without building a summary for every read.
func CurrentStatementSource(a *graph.CFGAuthority, owner, identity string, id uint64) (string, bool) {
	if a == nil || a.Context() == nil || !a.Valid() {
		return "", false
	}
	catalog := a.Context().SourceCatalog()
	snapshot, ok := catalog.InspectFunctionSnapshot(owner)
	if !ok {
		snapshot, ok = catalog.InspectEventSnapshot(owner, identity)
	}
	if !ok || !snapshot.Valid() {
		return "", false
	}
	header := snapshot.Header()
	if header.ID == id || header.File != snapshot.Identity() || header.Name == "" || sourceFunctionIdentity(header) != identity {
		return "", false
	}
	if name, _, valid := summarySignatureHeader(header.Text); !valid || name == "" {
		return "", false
	}
	line, ok := snapshot.CatalogStatement(id)
	return line.Text, ok && line.Active && !line.Ambiguous && line.ConditionalDepth == 0 && snapshot.Valid() && a.Valid()
}

func sourceFunctionIdentity(header source.Header) string {
	return fmt.Sprintf("%s:%d:%s", header.File, header.Line, strings.TrimSpace(header.Text))
}

func CurrentSourceFunction(a *graph.CFGAuthority, name string) (SummaryFunction, bool) {
	if a == nil || a.Context() == nil || !a.Valid() {
		return SummaryFunction{}, false
	}
	catalog := a.Context().SourceCatalog()
	if catalog == nil {
		return SummaryFunction{}, false
	}
	snapshot, found := catalog.InspectFunctionSnapshot(name)
	if !found || !snapshot.Valid() {
		return SummaryFunction{}, false
	}
	return currentSourceFunctionSnapshot(a, catalog, snapshot)
}

// CurrentSourceEvent resolves a particular event occurrence in the source catalog.
func CurrentSourceEvent(a *graph.CFGAuthority, name, identity string) (SummaryFunction, bool) {
	if a == nil || a.Context() == nil || !a.Valid() {
		return SummaryFunction{}, false
	}
	catalog := a.Context().SourceCatalog()
	if catalog == nil {
		return SummaryFunction{}, false
	}
	snapshot, found := catalog.InspectEventSnapshot(name, identity)
	if !found || !snapshot.Valid() {
		return SummaryFunction{}, false
	}
	return currentSourceFunctionSnapshot(a, catalog, snapshot)
}

func currentSourceFunctionSnapshot(a *graph.CFGAuthority, catalog *source.DeclarationCatalog, snapshot source.FunctionSnapshot) (SummaryFunction, bool) {
	header := snapshot.Header()
	identity := snapshot.Identity()
	function := summaryFunctionFromInspection(snapshot)
	if function.Name == "" || function.DefinitionIdentity != fmt.Sprintf("%s:%d", identity, header.Line) {
		return SummaryFunction{}, false
	}
	function.SyntaxPolicy = a.SyntaxPolicy()
	function.Profile = a.Profile()
	function.Context = a.Context()
	function.RequireSourceDeclarations = true
	function.CFG.NamePolicy = a.Context().NamePolicy()
	function.CFG.SyntaxPolicy = a.SyntaxPolicy()
	function.CFG.Profile = a.Profile()
	function.CFG.Authority = a
	function.CFG.FunctionIdentity = sourceFunctionIdentity(header)
	function.GlobalDeclarations = currentFunctionGlobalDeclarations(catalog, function)
	for _, line := range function.SourceLines {
		if !line.Active {
			continue
		}
		text := trimSyntaxSpace(line.Source, function.SyntaxPolicy)
		command, _ := sourceCommandWithPolicy(text, function.SyntaxPolicy)
		switch command {
		case "#FUNCTION", "#FUNCTIONS", "#DIM", "#DIMS", "#LOCALSIZE", "#LOCALSSIZE", "#ARGSIZE", "#ARGSSIZE":
			function.Declarations = append(function.Declarations, text)
			if command == "#FUNCTION" || command == "#FUNCTIONS" {
				function.ReturnDirective = command
			}
		}
		function.CFG.Nodes = append(function.CFG.Nodes, graph.Node{Source: text})
	}
	function.StringReturn = function.ReturnDirective == "#FUNCTIONS"
	return function, snapshot.Valid() && a.Valid()
}

func currentFunctionGlobalDeclarations(catalog *source.DeclarationCatalog, function SummaryFunction) []source.GlobalDeclaration {
	if catalog == nil {
		return nil
	}
	names := make(map[string]bool)
	for _, line := range function.SourceLines {
		for _, field := range strings.FieldsFunc(line.Source, func(r rune) bool {
			return !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_')
		}) {
			if normalized, ok := function.NamePolicy.Normalize(policy2.NameVariables, field); ok && normalized != "" {
				names[normalized] = true
			}
		}
	}
	return catalog.CurrentGlobalDeclarations(names)
}

type summaryBatchDependencyKey struct {
	snapshot *summaryBatchDependencySnapshot
	name     string
}

func summaryCapabilityDependenciesMatchCatalogWithBatchCache(capability *SummaryCapability, context *graph.Context, inspection *source.FunctionInspection, policy policy2.NamePolicy, syntax policy2.SyntaxPolicy, profile value.EngineProfile, valid, checked map[*SummaryCapability]bool, batchChecked map[summaryBatchDependencyKey]uint8) bool {
	if capability == nil || context == nil || inspection == nil {
		return false
	}
	if valid == nil {
		valid = make(map[*SummaryCapability]bool)
	}
	if checked == nil {
		checked = make(map[*SummaryCapability]bool)
	}
	if batchChecked == nil {
		batchChecked = make(map[summaryBatchDependencyKey]uint8)
	}
	return summaryCapabilityDependenciesMatchCatalogSeen(capability, context, inspection, policy, syntax, profile, valid, checked, batchChecked)
}

func summaryBatchDependenciesMatchCatalog(capability *SummaryCapability, context *graph.Context, policy policy2.NamePolicy, profile value.EngineProfile, checked map[summaryBatchDependencyKey]uint8) bool {
	if capability == nil || context == nil {
		return false
	}
	catalog := context.SourceCatalog()
	if catalog == nil || catalog.Policy().Revision() != policy.Revision() {
		return false
	}
	inspection, ok := catalog.BeginInspection()
	if !ok {
		return false
	}
	valid := summaryBatchDependenciesMatchInspection(capability, inspection, policy, profile, checked)
	if !inspection.Valid() {
		for key, state := range checked {
			if key.snapshot == capability.batchDependencies && (state == 1 || state == 2) {
				delete(checked, key)
			}
		}
		return false
	}
	return valid
}

func summaryBatchDependenciesMatchInspection(capability *SummaryCapability, inspection *source.FunctionInspection, policy policy2.NamePolicy, profile value.EngineProfile, checked map[summaryBatchDependencyKey]uint8) bool {
	snapshot := capability.batchDependencies
	if snapshot == nil {
		return true
	}
	if inspection == nil || !snapshot.valid() || capability.batchRoot == "" {
		return false
	}
	touched := make([]summaryBatchDependencyKey, 0)
	var visit func(string, bool) bool
	visit = func(name string, root bool) bool {
		key := summaryBatchDependencyKey{snapshot: snapshot, name: name}
		switch checked[key] {
		case 1, 2:
			return true
		case 3:
			return false
		}
		entry, ok := snapshot.functions[name]
		if !ok {
			checked[key] = 3
			return false
		}
		checked[key] = 1
		touched = append(touched, key)
		if !root {
			current, found := inspection.Fresh(name)
			if !found {
				checked[key] = 3
				return false
			}
			function := summaryFunctionFromInspection(current)
			function.NamePolicy = policy
			function.Profile = profile
			function.Debug = entry.debug
			if function.Name == "" || function.DefinitionIdentity != entry.identity || summaryDefinitionSourceDigest(function) != entry.definitionHash {
				checked[key] = 3
				return false
			}
		}
		for _, target := range entry.calls {
			if !visit(target, false) {
				checked[key] = 3
				return false
			}
		}
		checked[key] = 2
		return true
	}
	result := visit(capability.batchRoot, true)
	if !result {
		for _, key := range touched {
			if checked[key] == 1 || checked[key] == 2 {
				checked[key] = 0
			}
		}
	}
	return result
}

func summaryCapabilityDependenciesMatchCatalogSeen(capability *SummaryCapability, context *graph.Context, inspection *source.FunctionInspection, policy policy2.NamePolicy, syntax policy2.SyntaxPolicy, profile value.EngineProfile, valid, checked map[*SummaryCapability]bool, batchChecked map[summaryBatchDependencyKey]uint8) bool {
	if checked[capability] {
		return valid[capability]
	}
	if valid[capability] {
		return true
	}
	checked[capability] = true
	if !summaryBatchDependenciesMatchInspection(capability, inspection, policy, profile, batchChecked) {
		valid[capability] = false
		return false
	}
	seen := make(map[string]bool, len(capability.dependencies))
	for rawName, dependency := range capability.dependencies {
		if dependency == nil || !dependency.Valid() || dependency.Profile() != profile || dependency.policyRevision != policy.Revision() || dependency.syntaxRevision != syntax.Revision() {
			valid[capability] = false
			return false
		}
		name, ok := policy.Normalize(policy2.NameFunctions, rawName)
		if !ok || name == "" || seen[name] {
			valid[capability] = false
			return false
		}
		seen[name] = true
		snapshot, found := inspection.Fresh(name)
		if !found {
			valid[capability] = false
			return false
		}
		function := summaryFunctionFromInspection(snapshot)
		function.NamePolicy = policy
		function.SyntaxPolicy = syntax
		function.Profile = profile
		function.Debug = dependency.Debug()
		function.CFG.NamePolicy = policy
		function.CFG.SyntaxPolicy = syntax
		function.CFG.Profile = profile
		if dependency.contextCatalog {
			function.Context = context
		}
		if function.Name == "" || !dependency.ValidForSource(function) {
			valid[capability] = false
			return false
		}
		if !summaryCapabilityDependenciesMatchCatalogSeen(dependency, context, inspection, policy, syntax, profile, valid, checked, batchChecked) {
			valid[capability] = false
			return false
		}
	}
	valid[capability] = true
	return true
}

func (c SummaryCallCapability) BindingDigest() [32]byte {
	h := evidence.NewDigest()
	h.WriteString(c.Revision.Identity)
	h.WriteString(c.Revision.SHA256)
	if c.Debug {
		h.WriteUint64(1)
	} else {
		h.WriteUint64(0)
	}
	if c.Capability == nil {
		h.WriteUint64(0)
	} else {
		h.WriteUint64(1)
		if c.Capability.Valid() {
			h.WriteUint64(1)
		} else {
			h.WriteUint64(0)
		}
		h.WriteString(string(c.Capability.seal[:]))
		h.WriteString(c.CallProof().Seal())
	}
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

func (c SummaryCallCapability) EqualSummaryBinding(other graph.SummaryBinding) bool {
	current, ok := other.(SummaryCallCapability)
	if !ok || c.Debug != current.Debug || c.Revision != current.Revision {
		return false
	}
	if c.Capability == nil || current.Capability == nil {
		return c.Capability == current.Capability
	}
	return c.Capability.Valid() && current.Capability.Valid() && c.Capability.seal == current.Capability.seal
}

func LookupSummary(authority *graph.CFGAuthority, name string) (SummaryCallCapability, bool) {
	if authority == nil || !authority.Valid() {
		return SummaryCallCapability{}, false
	}
	binding, ok := authority.LookupSummaryBinding(name)
	if !ok {
		return SummaryCallCapability{}, false
	}
	bundle, ok := binding.(SummaryCallCapability)
	return bundle, ok
}

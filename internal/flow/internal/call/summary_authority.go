package call

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type Lookup struct {
	entries     map[string]pksummary.SummaryCallCapability
	branches    map[string]*BranchPlan
	selected    map[string]bool
	existCSV    proofsource.ExistCSVCapability
	hasCSV      bool
	erd         proofsource.ERDNameCatalog
	hasERD      bool
	namePolicy  pkpolicy.NamePolicy
	syntax      pkpolicy.SyntaxPolicy
	syntaxKnown bool
	syntaxMixed bool
}

func FunctionSummaryAuthorities(summaries map[string]Summary, policies ...pkpolicy.NamePolicy) *Lookup {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	table := &Lookup{entries: make(map[string]pksummary.SummaryCallCapability, len(summaries)), branches: make(map[string]*BranchPlan), namePolicy: policy}
	for name, summary := range summaries {
		if summary.Capability.ValidForRevision(summary.SourceRevision) {
			name = flowvalue.FunctionFactName(policy, name)
			capability := pksummary.SummaryCallCapability{
				Capability: summary.Capability,
				Revision:   summary.SourceRevision,
				Debug:      summary.Capability.Debug(),
			}
			table.entries[name] = capability
			table.AddSyntax(capability.Capability.SyntaxPolicy())
		}
		if summary.BranchPlan != nil {
			name = flowvalue.FunctionFactName(policy, name)
			table.branches[name] = summary.BranchPlan
		}
	}
	return table
}

func (table *Lookup) SelectReferenced(referenced map[string]bool) *Lookup {
	if table == nil {
		return nil
	}
	selected := &Lookup{entries: table.entries, branches: table.branches, selected: make(map[string]bool, min(len(referenced), len(table.entries)+len(table.branches))), existCSV: table.existCSV, hasCSV: table.hasCSV, erd: table.erd, hasERD: table.hasERD, namePolicy: table.namePolicy}
	for name, used := range referenced {
		if !used {
			continue
		}
		name = flowvalue.FunctionFactName(table.namePolicy, name)
		if table.selected != nil && !table.selected[name] {
			continue
		}
		if capability, ok := table.entries[name]; ok {
			selected.selected[name] = true
			selected.AddSyntax(capability.Capability.SyntaxPolicy())
		}
		if _, ok := table.branches[name]; ok {
			selected.selected[name] = true
		}
	}
	return selected
}

func (table *Lookup) WithExistCSV(capability proofsource.ExistCSVCapability, present bool) *Lookup {
	if !present {
		return table
	}
	if table == nil {
		return &Lookup{existCSV: capability, hasCSV: true}
	}
	return &Lookup{entries: table.entries, branches: table.branches, selected: table.selected, existCSV: capability, hasCSV: true, erd: table.erd, hasERD: table.hasERD, namePolicy: table.namePolicy, syntax: table.syntax, syntaxKnown: table.syntaxKnown, syntaxMixed: table.syntaxMixed}
}

func (table *Lookup) WithERD(catalog proofsource.ERDNameCatalog, present bool) *Lookup {
	if !present {
		return table
	}
	if table == nil {
		return &Lookup{erd: catalog, hasERD: true}
	}
	return &Lookup{entries: table.entries, branches: table.branches, selected: table.selected, existCSV: table.existCSV, hasCSV: table.hasCSV, erd: catalog, hasERD: true, namePolicy: table.namePolicy, syntax: table.syntax, syntaxKnown: table.syntaxKnown, syntaxMixed: table.syntaxMixed}
}

func (table *Lookup) LookupBranchReturn(name string) (*BranchPlan, bool) {
	if table == nil {
		return nil, false
	}
	name = flowvalue.FunctionFactName(table.namePolicy, name)
	if table.selected != nil && !table.selected[name] {
		return nil, false
	}
	plan, ok := table.branches[name]
	if !ok {
		// A current entry without a plan must still shadow an older source.
		_, ok = table.entries[name]
	}
	return plan, ok
}

func (table *Lookup) LookupExistCSV() (proofsource.ExistCSVCapability, bool) {
	if table == nil || !table.hasCSV {
		return proofsource.ExistCSVCapability{}, false
	}
	return table.existCSV, true
}

func (table *Lookup) LookupERDCapability(variable string, dimension int, explicit bool) (proofsource.ERDNameCapability, bool) {
	if table == nil || !table.hasERD {
		return proofsource.ERDNameCapability{}, false
	}
	return table.erd.Capability(variable, dimension, explicit)
}

func (table *Lookup) LookupSummaryEntry(name string) (pksummary.SummaryCallCapability, bool) {
	if table == nil {
		return pksummary.SummaryCallCapability{}, false
	}
	name = flowvalue.FunctionFactName(table.namePolicy, name)
	if table.selected != nil && !table.selected[name] {
		return pksummary.SummaryCallCapability{}, false
	}
	bundle, ok := table.entries[name]
	return bundle, ok
}

func (table *Lookup) LookupSummary(name string) (pksummary.SummaryCallCapability, bool) {
	bundle, ok := table.LookupSummaryEntry(name)
	if !ok || bundle.Capability == nil || !bundle.Capability.ValidForRevision(bundle.Revision) {
		return pksummary.SummaryCallCapability{}, false
	}
	return bundle, true
}

func (table *Lookup) SyntaxPolicy() (pkpolicy.SyntaxPolicy, bool) {
	if table == nil || !table.syntaxKnown || table.syntaxMixed {
		return pkpolicy.SyntaxPolicy{}, false
	}
	return table.syntax, true
}

func (table *Lookup) AddSyntax(policy pkpolicy.SyntaxPolicy) {
	if table == nil || table.syntaxMixed {
		return
	}
	if !table.syntaxKnown {
		table.syntax, table.syntaxKnown = policy, true
		return
	}
	if table.syntax.Revision() != policy.Revision() {
		table.syntaxMixed = true
	}
}

func (table *Lookup) CfgAuthority(context *graph.Context, syntax pkpolicy.SyntaxPolicy, profile pkvalue.EngineProfile) *graph.CFGAuthority {
	var entries map[string]pksummary.SummaryCallCapability
	if table != nil {
		entries = table.entries
		if table.selected != nil {
			entries = make(map[string]pksummary.SummaryCallCapability, len(table.selected))
			for name := range table.selected {
				if capability, ok := table.entries[name]; ok {
					entries[name] = capability
				}
			}
		}
	}
	return pksummary.NewCFGAuthorityWithSyntax(context, entries, syntax, profile)
}

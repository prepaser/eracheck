package eval

import (
	"strings"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func ApplyStaticPrivateCallState(ir flowir.Statement, out flowstate.Editor, summary flowcall.Summary, invocation flowcall.SummaryInvocation, _ bool, authorities ...*flowcertificate.SourceAuthorities) {
	owner := flowir.StatementFunctionOwner(ir)
	if owner == "" {
		return
	}
	snapshot, ok := summary.PreservationToken.Snapshot()
	ok = ok && summary.PreservationToken.ValidForRevision(summary.SourceRevision) && snapshot.Policy.Equal(pkpolicy.NameFunctions, snapshot.Function, invocation.Target)
	var authority *flowcertificate.SourceAuthorities
	if len(authorities) > 0 {
		authority = authorities[0]
	}
	mayReenter := func(targetOwner string) bool {
		if ir.NamePolicy().Equal(pkpolicy.NameFunctions, targetOwner, invocation.Target) {
			return true
		}
		if ok && !snapshot.ScopedUnknown {
			return false
		}
		var cfgAuthority *pklineage.CFGAuthority
		if authority != nil {
			cfgAuthority = authority.CfgAuthority
		}
		if flowir.LiteralCharacterCallCannotReenter(ir, invocation.Target, cfgAuthority) {
			return false
		}
		if authority == nil {
			return true
		}
		return pklineage.StaticCallMayReenter(authority.CfgAuthority, invocation.Target, targetOwner, authority.NamePolicy, authority.SyntaxPolicy)
	}
	var qualified []string
	flowstate.RangeQualifiedFacts(out, func(fact flowstate.FactKey, _ flowvalue.Value) bool {
		name := strings.TrimPrefix(fact.Name, flowvalue.AbstractArrayPrefix)
		name, _, _ = strings.Cut(name, ":")
		_, qualifier, hasQualifier := strings.Cut(name, "@")
		if !hasQualifier || flowir.IsQualifiedLocalName(name) || !mayReenter(qualifier) {
			return true
		}
		qualified = append(qualified, name)
		return true
	})
	for _, name := range qualified {
		base, qualifier, _ := strings.Cut(name, "@")
		knownStatic := false
		known := false
		if len(authorities) > 0 && authorities[0] != nil {
			authority := authorities[0]
			names, found := pklineage.StaticPrivateOwnerNames(authority.CfgAuthority, qualifier, authority.NamePolicy, authority.SyntaxPolicy)
			known = found
			for _, candidate := range names {
				if base == candidate {
					knownStatic = true
					break
				}
			}
		}
		if !known || knownStatic {
			clearAbstractVariableState(out, name)
		}
	}
	if !mayReenter(owner) {
		return
	}
	names, known := flowir.StaticPrivateNames(ir)
	if !known {
		out.ClearMutableFacts()
		return
	}
	for _, name := range names {
		clearAbstractVariableState(out, name)
	}
}

func ApplyStaticPrivateCallPost(ir flowir.Statement, out flowstate.Editor, summary flowcall.Summary, invocation flowcall.SummaryInvocation, mustEvaluate bool, authorities ...*flowcertificate.SourceAuthorities) {
	owner := flowir.StatementFunctionOwner(ir)
	if !mustEvaluate || owner == "" || !ir.NamePolicy().Equal(pkpolicy.NameFunctions, owner, invocation.Target) || len(authorities) == 0 || authorities[0] == nil {
		return
	}
	names, known := flowir.StaticPrivateNames(ir)
	if !known {
		return
	}
	authority := authorities[0]
	site, ok := flowcertificate.RuntimeFactCallSiteWitness(ir, ir.Statement().Command, invocation, authority.SyntaxPolicy)
	if !ok {
		return
	}
	site.Authority = authority.CfgAuthority
	site.Profile = authority.Profile
	site.FunctionOwner = owner
	site.BindProfile()
	for _, name := range names {
		value, ok := pklineage.StaticPrivateCallPost(site, summary.Capability, summary.SourceRevision, name)
		if ok && value.Constant() {
			flowstate.SetAbstractWriteFact(out, name, certifiedPostAbstractValue(flowvalue.Constant(value.Min), name))
		}
	}
}

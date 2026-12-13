package lineage

import (
	"slices"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func verifyFormChoicePosts(w RuntimeFactCallWitness, fact string) bool {
	site := w.Site
	authority := site.Authority
	if authority == nil || !authority.Valid() || !site.ProfileBound() || site.Profile != authority.Profile() || !authority.SyntaxMatches(site.SyntaxPolicy) || site.NamePolicy.Revision() != authority.PolicyRevision() || !application.FormChoiceCall(site.Command) || site.Optional != (site.Command == "TRYCALLFORM") || site.Tail || len(site.Actuals) != 0 || site.FunctionOwner == "" || strings.TrimSpace(site.Source) != strings.TrimSpace(site.Statement) {
		return false
	}
	caller, ok := engine.CurrentSourceFunction(authority, site.FunctionOwner)
	if !ok || caller.CFG.FunctionIdentity != site.FunctionIdentity {
		return false
	}
	targets, _, ok := application.VerifyFormChoiceSet(authority, site.FunctionOwner, site.Statement)
	if !ok || len(targets) != len(w.ChoicePosts) || !slices.Contains(engine.TerminalGlobals(authority, site.FunctionOwner, targets...), fact) {
		return false
	}
	for i, target := range targets {
		post := w.ChoicePosts[i]
		if post.Target != target || !post.Post.ValidForRevision(post.Revision) || !runtimePostTokenContextMatches(post.Post, target, site.Profile, site.ProfileBound(), site.SyntaxPolicy, authority) || !post.Post.CertifiesGlobal(target, fact, w.Value) {
			return false
		}
	}
	return authority.Valid()
}

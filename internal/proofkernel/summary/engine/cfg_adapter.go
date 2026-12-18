package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	policy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	proofcfg "github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func buildCertificateCFG(nodes []graph.Node, certificate graph.CFGCertificate, targets map[string]bool) *graph.CompiledCFG {
	input, ok := topologyInput(nodes, certificate, targets)
	if !ok {
		return nil
	}
	return graph.BuildTopology(input)
}

func topologyInput(nodes []graph.Node, certificate graph.CFGCertificate, targets map[string]bool) (graph.TopologyInput, bool) {
	identity := formCFGIdentity(certificate)
	lower := make([]proofcfg.Node, len(nodes))
	for index, node := range nodes {
		lower[index] = lowerCFGNode(node, certificate, index, identity)
	}
	if !authenticateGuardedProjection(certificate, nodes, lower) {
		return graph.TopologyInput{}, false
	}
	authenticateLabelUncertainty(certificate, nodes, lower)
	authenticateRepeatBodyStability(certificate, nodes, lower)
	var nonReturning []bool
	for index := range nodes {
		if sourceNonReturningAt(nodes, index, targets, certificate.Available, certificate.Authority, certificate.NamePolicy, certificate.SyntaxPolicy, certificate.Profile) {
			if nonReturning == nil {
				nonReturning = make([]bool, len(nodes))
			}
			nonReturning[index] = true
		}
	}
	input := graph.TopologyInput{
		Nodes: lower, FunctionIdentity: certificate.FunctionIdentity, SourceCount: len(certificate.Nodes),
		NamePolicy: certificate.NamePolicy, SyntaxPolicy: certificate.SyntaxPolicy,
		Profile: certificate.Profile, Authority: certificate.Authority, Available: certificate.Available,
		NonReturningTargets: targets, NodeNonReturning: nonReturning, Overrides: certificate.NonReturningOverrides(),
		ClosedProfile: certificate.ClosedProfile, UnknownTryFallbacks: certificate.UnknownTryFallbacks(),
	}
	return input, true
}

func authenticateGuardedProjection(certificate graph.CFGCertificate, nodes []graph.Node, lower []proofcfg.Node) bool {
	if certificate.Authority == nil || certificate.Authority.Context() == nil {
		return true
	}
	possible := false
	for _, node := range nodes[:len(certificate.Nodes)] {
		if strings.HasPrefix(strings.TrimSpace(node.Source), "[") {
			possible = true
			break
		}
	}
	if !possible {
		return true
	}
	_, header, ok := strings.Cut(certificate.FunctionIdentity, ":@")
	if !ok || !certificate.Authority.Valid() {
		return false
	}
	owner, _, _ := strings.Cut(header, "(")
	catalog := certificate.Authority.Context().SourceCatalog()
	if catalog == nil {
		return false
	}
	snapshot, ok := catalog.InspectFunctionSnapshot(strings.TrimSpace(owner))
	if !ok || !snapshot.Valid() {
		return false
	}
	body := snapshot.CatalogBody()
	guarded := false
	for _, line := range body {
		guarded = guarded || line.GuardRole != proofsource.GuardNone
	}
	if !guarded {
		return true
	}
	if len(body) == 0 {
		return false
	}
	sourceHeader := snapshot.Header()
	if fmt.Sprintf("%s:%d:%s", snapshot.Identity(), sourceHeader.Line, strings.TrimSpace(sourceHeader.Text)) != certificate.FunctionIdentity {
		return false
	}
	index := 0
	for _, line := range body[1:] {
		if !line.Active {
			continue
		}
		text := trimSyntaxSpace(line.Text, certificate.SyntaxPolicy)
		if text == "" || strings.HasPrefix(text, ";") || strings.HasPrefix(text, "#") || strings.HasPrefix(text, "@") {
			continue
		}
		if index >= len(certificate.Nodes) || text != trimSyntaxSpace(nodes[index].Source, certificate.SyntaxPolicy) {
			return false
		}
		if line.GuardRole != proofsource.GuardNone && line.GuardDebug != certificate.SyntaxPolicy.Debug {
			return false
		}
		switch line.GuardRole {
		case proofsource.GuardAnchor:
			lower[index].Command = "PPGUARD"
		case proofsource.GuardOptional:
			lower[index].Optional = true
			lower[index].GuardGroup = line.GuardGroup
		}
		index++
	}
	for index < len(certificate.Nodes) && trimSyntaxSpace(nodes[index].Source, certificate.SyntaxPolicy) == "" {
		index++
	}
	return index == len(certificate.Nodes) && snapshot.Valid() && certificate.Authority.Valid()
}

func authenticateLabelUncertainty(certificate graph.CFGCertificate, nodes []graph.Node, lower []proofcfg.Node) {
	if certificate.Authority == nil {
		return
	}
	hasLabels := false
	for _, node := range lower {
		hasLabels = hasLabels || node.Label
	}
	if !hasLabels {
		return
	}
	markUnknown := func() {
		for i := range lower {
			if lower[i].Label {
				lower[i].LabelUncertain = true
			}
		}
	}
	_, header, ok := strings.Cut(certificate.FunctionIdentity, ":@")
	if !ok || !certificate.Authority.Valid() || certificate.Authority.Context() == nil {
		markUnknown()
		return
	}
	owner, _, _ := strings.Cut(header, "(")
	catalog := certificate.Authority.Context().SourceCatalog()
	if catalog == nil {
		markUnknown()
		return
	}
	snapshot, ok := catalog.InspectFunctionSnapshot(strings.TrimSpace(owner))
	if !ok || !snapshot.Valid() {
		markUnknown()
		return
	}
	sourceHeader := snapshot.Header()
	identity := fmt.Sprintf("%s:%d:%s", snapshot.Identity(), sourceHeader.Line, strings.TrimSpace(sourceHeader.Text))
	if identity != certificate.FunctionIdentity {
		markUnknown()
		return
	}
	count := len(certificate.Nodes)
	for count > 0 && trimSyntaxSpace(nodes[count-1].Source, certificate.SyntaxPolicy) == "" {
		count--
	}
	body := snapshot.CatalogBody()
	if len(body) == 0 {
		markUnknown()
		return
	}
	match := func(filtered bool) ([]bool, bool) {
		var ambiguous []bool
		for _, line := range body[1:] {
			if !line.Active {
				continue
			}
			text := trimSyntaxSpace(line.Text, certificate.SyntaxPolicy)
			if filtered && (text == "" || strings.HasPrefix(text, ";") || strings.HasPrefix(text, "#") || strings.HasPrefix(text, "@")) {
				continue
			}
			index := len(ambiguous)
			if index >= count || text != trimSyntaxSpace(nodes[index].Source, certificate.SyntaxPolicy) {
				return nil, false
			}
			ambiguous = append(ambiguous, line.Ambiguous)
		}
		return ambiguous, len(ambiguous) == count
	}
	ambiguous, matched := match(false)
	if !matched {
		ambiguous, matched = match(true)
	}
	if !matched || !snapshot.Valid() || !certificate.Authority.Valid() {
		markUnknown()
		return
	}
	for i, uncertain := range ambiguous {
		if lower[i].Label && uncertain {
			lower[i].LabelUncertain = true
		}
	}
}

func lowerCFGNode(node graph.Node, certificate graph.CFGCertificate, index int, identity [sha256.Size]byte) proofcfg.Node {
	constant, known := node.Constant()
	forEmpty, forKnown := node.ForBounds()
	return proofcfg.Node{
		Source: node.Source, Command: node.Command, Name: node.Name, Target: node.Target,
		Operand: node.Operand(), DynamicTarget: node.DynamicTarget, Label: node.Label,
		Constant: constant, ConstantKnown: known,
		CaseMatch: proofcfg.CaseMatch(node.CaseMatch()), CaseEmpty: node.EmptyCase(),
		ForEmpty: forEmpty, ForKnown: forKnown,
		FormTarget: formTargetEvidence(node, certificate, index, identity),
	}
}

func formTargetEvidence(node graph.Node, certificate graph.CFGCertificate, index int, identity [sha256.Size]byte) evidence.FormTargetProof {
	if node.FormTarget == nil || index < 0 || index >= len(certificate.Nodes) {
		return evidence.FormTargetProof{}
	}
	if !formTargetMatchesNode(node.FormTarget, identity, node.Source, index) {
		return evidence.FormTargetProof{}
	}
	command, operand := proofcfg.CommandWithPolicy(node.Source, certificate.SyntaxPolicy)
	namespace := pksyntax.FormTargetNamespace(command)
	if !node.FormTarget.Verify(uint8(namespace), uint8(certificate.Profile), operand, node.Target, certificate.NamePolicy.Revision()) {
		return evidence.FormTargetProof{}
	}
	fingerprint := node.FormTarget.Fingerprint()
	input := evidence.FormTargetProofInput{
		Source: operand, Target: node.Target, Namespace: uint8(namespace), Profile: uint8(certificate.Profile),
		SourceSHA256: hex.EncodeToString(identity[:]), Node: index,
		FunctionID: certificate.FunctionIdentity, Fingerprint: hex.EncodeToString(fingerprint[:]),
	}
	proof, ok := evidence.IssueFormTargetProof(input)
	if !ok {
		return evidence.FormTargetProof{}
	}
	return proof
}

func formAuthOptions(certificate graph.CFGCertificate) proofcfg.AuthOptions {
	resolver := certificate.Authority.FormResolver(certificate.FunctionIdentity, certificate.NamePolicy, certificate.SyntaxPolicy, certificate.Profile)
	return proofcfg.AuthOptions{
		NamePolicy: certificate.NamePolicy, SyntaxPolicy: certificate.SyntaxPolicy, Profile: certificate.Profile,
		FormVariable: resolver.Variable, IntegerCall: resolver.IntegerCall, RuntimeCall: resolver.RuntimeCall,
	}
}

func authenticateNodeForCertificate(node graph.Node, certificate graph.CFGCertificate, index int, identity [sha256.Size]byte, options proofcfg.AuthOptions) graph.Node {
	lower := proofcfg.AuthenticateNode(lowerCFGNode(node, certificate, index, identity), options)
	return graph.ApplySourceNode(node, lower)
}

func functionAvailabilityFor(target string, available map[string]bool, authority *graph.CFGAuthority, names policy.NamePolicy, syntax ...policy.SyntaxPolicy) (bool, bool) {
	if authority != nil {
		return authority.ResolveFor(names, target, syntax...)
	}
	if available == nil {
		return false, false
	}
	return available[target], true
}

func functionAvailableFor(target string, available map[string]bool, authority *graph.CFGAuthority, names policy.NamePolicy, syntax ...policy.SyntaxPolicy) bool {
	present, known := functionAvailabilityFor(target, available, authority, names, syntax...)
	return known && present
}

func declaredTryCGotoTarget(nodes []graph.Node, target string, policies ...policy.NamePolicy) (bool, bool) {
	names := defaultNamePolicy()
	if len(policies) != 0 {
		names = policies[0]
	}
	lower := make([]proofcfg.Node, len(nodes))
	for index, node := range nodes {
		lower[index] = proofcfg.Node{Command: node.Command, Name: node.Name, Label: node.Label}
	}
	return proofcfg.DeclaredTryCGotoTarget(lower, target, names)
}

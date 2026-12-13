package lineage

import (
	"crypto/sha256"
	encodingbinary "encoding/binary"
	"encoding/hex"
)

// RuntimeSourceDigest returns a stable digest of the ordered source and
// runtime context used by a proof. Length prefixes keep adjacent fields
// unambiguous and make a reordered or omitted node invalidate the digest.
func RuntimeSourceDigest(certificate CFGCertificate) string {
	hash := sha256.New()
	var length [8]byte
	write := func(value string) {
		encodingbinary.BigEndian.PutUint64(length[:], uint64(len(value)))
		_, _ = hash.Write(length[:])
		_, _ = hash.Write([]byte(value))
	}
	write("eracheck-runtime-source-v2")
	write(certificate.NamePolicy.Revision())
	write(certificate.SyntaxPolicy.Revision())
	_, _ = hash.Write([]byte{byte(certificate.Profile)})
	write(certificate.FunctionIdentity)
	for _, node := range certificate.Nodes {
		write(node.Source)
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func sameRuntimeCFGContext(left, right CFGCertificate) bool {
	return proofCFGContextCompatible(left, right) && left.FunctionIdentity == right.FunctionIdentity
}

func runtimeCFGSourceView(cfg CFGCertificate) (*outputFunctionView, bool) {
	authority := cfg.Authority
	if authority == nil || !authority.Valid() || authority.Profile() != cfg.Profile ||
		authority.PolicyRevision() != cfg.NamePolicy.Revision() || !authority.SyntaxMatches(cfg.SyntaxPolicy) {
		return nil, false
	}
	owner, ok := callSiteFunctionOwner(cfg.FunctionIdentity, cfg.NamePolicy)
	if !ok {
		return nil, false
	}
	view, ok := sourceFunctionView(authority, owner)
	if !ok {
		view, ok = sourceEventView(authority, owner, cfg.FunctionIdentity)
	}
	if !ok || !view.complete || view.function.CFG.FunctionIdentity != cfg.FunctionIdentity {
		return nil, false
	}
	return view, authority.Valid()
}

func runtimeCFGStatementMatches(cfg CFGCertificate, at int) bool {
	view, ok := runtimeCFGSourceView(cfg)
	if !ok || at < 0 || at >= len(cfg.Nodes) {
		return false
	}
	count := len(cfg.Nodes)
	for count > 0 && trimSyntaxSpace(cfg.Nodes[count-1].Source, cfg.SyntaxPolicy) == "" {
		count--
	}
	if at >= count {
		return false
	}
	source := view.function.CFG.Nodes
	match := func(index int) bool {
		return trimSyntaxSpace(cfg.Nodes[at].Source, cfg.SyntaxPolicy) == trimSyntaxSpace(source[index].Source, cfg.SyntaxPolicy)
	}
	if count == len(view.executable) && match(view.executable[at]) {
		return cfg.Authority.Valid()
	}
	return count == len(source) && match(at) && cfg.Authority.Valid()
}

func runtimeCFGSourceMatches(cfg CFGCertificate) bool {
	view, ok := runtimeCFGSourceView(cfg)
	if !ok {
		return false
	}
	nodes := cfg.Nodes
	for len(nodes) > 0 && trimSyntaxSpace(nodes[len(nodes)-1].Source, cfg.SyntaxPolicy) == "" {
		nodes = nodes[:len(nodes)-1]
	}
	source := view.function.CFG.Nodes
	match := func(indexes []int) bool {
		if len(nodes) != len(indexes) {
			return false
		}
		for i, index := range indexes {
			if trimSyntaxSpace(nodes[i].Source, cfg.SyntaxPolicy) != trimSyntaxSpace(source[index].Source, cfg.SyntaxPolicy) {
				return false
			}
		}
		return true
	}
	if match(view.executable) {
		return cfg.Authority.Valid()
	}
	if len(nodes) != len(source) {
		return false
	}
	for i := range nodes {
		if trimSyntaxSpace(nodes[i].Source, cfg.SyntaxPolicy) != trimSyntaxSpace(source[i].Source, cfg.SyntaxPolicy) {
			return false
		}
	}
	return cfg.Authority.Valid()
}

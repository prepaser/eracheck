package graph

import (
	"crypto/sha256"
	"sort"
	"sync"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"

	proofcfg "github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type TopologyInput struct {
	Nodes               []proofcfg.Node
	FunctionIdentity    string
	SourceCount         int
	NamePolicy          policy.NamePolicy
	SyntaxPolicy        policy.SyntaxPolicy
	Profile             value.EngineProfile
	Authority           *CFGAuthority
	Available           map[string]bool
	NonReturningTargets map[string]bool
	NodeNonReturning    []bool
	Overrides           []bool
	ClosedProfile       bool
	UnknownTryFallbacks bool
}

var topologyDigests = sync.Pool{New: func() any { return evidence.NewDigest() }}

func (input TopologyInput) Digest() [sha256.Size]byte {
	h := topologyDigests.Get().(*evidence.Digest)
	h.Reset()
	defer topologyDigests.Put(h)
	writeString := h.WriteString
	writeBool := func(b bool) {
		if b {
			_ = h.WriteByte(1)
		} else {
			_ = h.WriteByte(0)
		}
	}
	writeInt := h.WriteRawUint64
	writeString(input.FunctionIdentity)
	writeInt(uint64(input.SourceCount))
	writeString(input.NamePolicy.Revision())
	writeString(input.SyntaxPolicy.Revision())
	writeInt(uint64(input.Profile))
	if input.Authority == nil {
		writeBool(false)
	} else {
		writeBool(true)
		writeString(input.Authority.CatalogDigest())
		writeString(input.Authority.SourceDigest())
		writeString(input.Authority.PolicyRevision())
		writeString(input.Authority.SyntaxPolicy().Revision())
		writeInt(uint64(input.Authority.Profile()))
		writeBool(input.Authority.Valid())
	}
	writeBool(input.ClosedProfile)
	writeBool(input.UnknownTryFallbacks)
	writeMap := func(values map[string]bool) {
		writeBool(values != nil)
		keys := make([]string, 0, len(values))
		for key := range values {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		writeInt(uint64(len(keys)))
		for _, key := range keys {
			writeString(key)
			writeBool(values[key])
		}
	}
	writeMap(input.Available)
	writeMap(input.NonReturningTargets)
	writeInt(uint64(len(input.Overrides)))
	for _, b := range input.Overrides {
		writeBool(b)
	}
	writeInt(uint64(len(input.NodeNonReturning)))
	for _, b := range input.NodeNonReturning {
		writeBool(b)
	}
	writeInt(uint64(len(input.Nodes)))
	for _, node := range input.Nodes {
		writeString(node.Source)
		writeString(node.Command)
		writeString(node.Name)
		writeString(node.Target)
		writeString(node.Operand)
		writeBool(node.DynamicTarget)
		writeBool(node.Label)
		writeBool(node.LabelUncertain)
		writeInt(uint64(node.Constant))
		writeBool(node.ConstantKnown)
		writeInt(uint64(node.CaseMatch))
		writeBool(node.CaseEmpty)
		writeBool(node.ForEmpty)
		writeBool(node.ForKnown)
		writeBool(node.RepeatBodyStable)
		writeBool(node.Optional)
		writeInt(uint64(node.GuardGroup))
		p := node.FormTarget
		writeBool(p.Valid())
		writeString(p.Source())
		writeString(p.Target())
		writeInt(uint64(p.Namespace()))
		writeInt(uint64(p.Profile()))
		writeString(p.SourceSHA256())
		writeInt(uint64(p.Node()))
		writeString(p.FunctionID())
	}
	return h.Sum256()
}

// BuildTopology compiles lowered nodes without authenticating their source.
func BuildTopology(input TopologyInput) *CompiledCFG {
	options := proofcfg.TopologyOptions{NamePolicy: input.NamePolicy, SyntaxPolicy: input.SyntaxPolicy, Profile: input.Profile, Available: input.Available, NonReturning: input.NonReturningTargets, Closed: input.ClosedProfile, UnknownTryFallbacks: input.UnknownTryFallbacks}
	options.NodeNonReturning = func(index int) bool {
		return index >= 0 && index < len(input.NodeNonReturning) && input.NodeNonReturning[index]
	}
	if input.Authority != nil {
		options.FunctionAvailability = func(target string) (bool, bool) {
			return input.Authority.ResolveFor(input.NamePolicy, target, input.SyntaxPolicy)
		}
	}
	return wrapCompiledGraph(proofcfg.Build(input.Nodes, options))
}

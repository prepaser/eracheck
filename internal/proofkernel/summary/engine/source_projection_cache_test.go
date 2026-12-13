package engine

import (
	"sync"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	summaryauth "github.com/prepaser/eracheck/internal/proofkernel/summary/internal/authorization"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestSourceProjectionCache(t *testing.T) {
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]source.Line{"MAIN.ERB": {{Text: "@MAIN", Active: true, ID: 1}}}}
	ctx := graph.NewContext(source.CompileDeclarationSnapshot(reader))
	defer ctx.Release()
	c := graph.CFGCertificate{Authority: NewCFGAuthority(ctx, nil), NamePolicy: ctx.NamePolicy(), SyntaxPolicy: policy.DefaultSyntaxPolicy(), Profile: value.EngineCommon, Nodes: []graph.Node{{Source: "PRINTL ok"}, {Source: "FOR I, 0, 2"}, {Source: "$INSIDE"}, {Source: "NEXT"}, {Source: "RETURN"}}}
	digest := sourceProjectionDigest(c)
	proof := summaryauth.IssueCFGTopologyProof(digest)
	if SourceProjectionHasOutsideEntry(c, 1, 3) {
		t.Fatal("fallthrough entered loop interior")
	}
	projection, ok := ctx.CachedSourceProjection(c.Authority, digest, proof)
	if !ok {
		t.Fatal("source projection was not cached")
	}
	if got, valid := projection.HasOutsideEntry(1, 3); !valid || got {
		t.Fatalf("cached entry = %v, valid = %v", got, valid)
	}
	if _, ok := ctx.StoreSourceProjection(c.Authority, digest, compileSourceProjection(c), len(c.Nodes), summaryauth.CFGTopologyProof{}); ok {
		t.Fatal("accepted an unauthorized projection")
	}
	c.Nodes[0].Source = "GOTO INSIDE"
	if !SourceProjectionHasOutsideEntry(c, 1, 3) {
		t.Fatal("source mutation reused stale graph")
	}
	c.Nodes[0].Source = "PRINTL ok"
	c.Nodes[0].Command, c.Nodes[0].Target = "GOTO", "INSIDE"
	if SourceProjectionHasOutsideEntry(c, 1, 3) {
		t.Fatal("producer metadata affected source projection")
	}
	if same, ok := ctx.CachedSourceProjection(c.Authority, digest, proof); !ok || same != projection {
		t.Fatal("projection was not reused")
	}
	for _, mismatch := range []func(*graph.CFGCertificate){
		func(c *graph.CFGCertificate) { c.Profile = value.EngineEmuera1824 },
		func(c *graph.CFGCertificate) {
			c.NamePolicy = policy.NamePolicy{Variables: policy.NameMatchExact, Functions: policy.NameMatchExact, Labels: policy.NameMatchExact, Configured: true}
		},
		func(c *graph.CFGCertificate) {
			c.SyntaxPolicy.AllowFullWidthSpace = false
			c.SyntaxPolicy.Configured = true
		},
	} {
		changed := c
		mismatch(&changed)
		SourceProjectionHasOutsideEntry(changed, 1, 3)
		key := sourceProjectionDigest(changed)
		if _, ok := ctx.CachedSourceProjection(changed.Authority, key, summaryauth.IssueCFGTopologyProof(key)); ok {
			t.Fatal("cached projection with mismatched authority")
		}
	}
	ctx.Release()
	if _, valid := projection.HasOutsideEntry(1, 3); valid {
		t.Fatal("released projection remains valid")
	}
}

func TestSourceProjectionConcurrentRelease(t *testing.T) {
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]source.Line{"MAIN.ERB": {{Text: "@MAIN", Active: true, ID: 1}}}}
	ctx := graph.NewContext(source.CompileDeclarationSnapshot(reader))
	c := graph.CFGCertificate{Authority: NewCFGAuthority(ctx, nil), NamePolicy: ctx.NamePolicy(), SyntaxPolicy: policy.DefaultSyntaxPolicy(), Nodes: []graph.Node{{Source: "GOTO INSIDE"}, {Source: "FOR I, 0, 2"}, {Source: "$INSIDE"}, {Source: "NEXT"}}}
	var wg sync.WaitGroup
	failures := make(chan struct{}, 80)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				if !SourceProjectionHasOutsideEntry(c, 1, 3) {
					failures <- struct{}{}
				}
			}
		}()
	}
	ctx.Release()
	wg.Wait()
	close(failures)
	if len(failures) != 0 {
		t.Fatal("concurrent release changed the source-only result")
	}
}

func TestSourceProjectionMatchesFreshCompilation(t *testing.T) {
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]source.Line{"MAIN.ERB": {{Text: "@MAIN", Active: true, ID: 1}}}}
	ctx := graph.NewContext(source.CompileDeclarationSnapshot(reader))
	defer ctx.Release()
	c := graph.CFGCertificate{Authority: NewCFGAuthority(ctx, nil), NamePolicy: ctx.NamePolicy(), SyntaxPolicy: policy.DefaultSyntaxPolicy()}
	for _, lines := range [][]string{
		{"IF 0", "GOTO INSIDE", "ENDIF", "FOR I,0,2", "$INSIDE", "NEXT"},
		{"SELECTCASE 1", "CASE 2", "GOTO INSIDE", "ENDSELECT", "FOR I,0,2", "$INSIDE", "NEXT"},
		{"CALL UNKNOWN", "GOTO INSIDE", "FOR I,0,2", "$INSIDE", "NEXT"},
	} {
		c.Nodes = make([]graph.Node, len(lines))
		for i, line := range lines {
			c.Nodes[i].Source = line
		}
		fresh := compileSourceProjection(c)
		for start := range c.Nodes {
			for end := start; end < len(c.Nodes); end++ {
				want := sourceProjectionHasOutsideEntry(fresh, len(c.Nodes), start, end)
				if got := SourceProjectionHasOutsideEntry(c, start, end); got != want {
					t.Fatalf("source %q interval %d..%d: got %v want %v", lines, start, end, got, want)
				}
			}
		}
	}
}

func TestSourceProjectionPreservesExactLabels(t *testing.T) {
	names := policy.NamePolicy{Variables: policy.NameMatchExact, Functions: policy.NameMatchExact, Labels: policy.NameMatchExact, Configured: true}
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]source.Line{"MAIN.ERB": {{Text: "@MAIN", Active: true, ID: 1}}}}
	ctx := graph.NewContext(source.CompileDeclarationSnapshot(reader, names))
	defer ctx.Release()
	c := graph.CFGCertificate{NamePolicy: names, SyntaxPolicy: policy.DefaultSyntaxPolicy(), Nodes: []graph.Node{
		{Source: "GOTO inside"}, {Source: "FOR I,0,2"}, {Source: "$inside"}, {Source: "PRINTV I"}, {Source: "NEXT"}, {Source: "$INSIDE"}, {Source: "RETURN"},
	}}
	for _, authority := range []*graph.CFGAuthority{nil, NewCFGAuthority(ctx, nil)} {
		c.Authority = authority
		for range 2 {
			if !SourceProjectionHasOutsideEntry(c, 1, 4) {
				t.Fatal("exact label target inside the loop was lost")
			}
		}
		c.Nodes[0].Source = "GOTO INSIDE"
		if SourceProjectionHasOutsideEntry(c, 1, 4) {
			t.Fatal("distinct label outside the loop was merged")
		}
		c.Nodes[0].Source = "GOTO inside"
	}
}

func TestSourceProjectionOwnsGraph(t *testing.T) {
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]source.Line{"MAIN.ERB": {{Text: "@MAIN", Active: true, ID: 1}}}}
	ctx := graph.NewContext(source.CompileDeclarationSnapshot(reader))
	defer ctx.Release()
	authority := NewCFGAuthority(ctx, nil)
	c := graph.CFGCertificate{Authority: authority, NamePolicy: ctx.NamePolicy(), SyntaxPolicy: policy.DefaultSyntaxPolicy(), Nodes: []graph.Node{{Source: "PRINTL ok"}, {Source: "FOR I,0,2"}, {Source: "$INSIDE"}, {Source: "NEXT"}}}
	compiled := compileSourceProjection(c)
	digest := sourceProjectionDigest(c)
	projection, ok := ctx.StoreSourceProjection(authority, digest, compiled, len(c.Nodes), summaryauth.IssueCFGTopologyProof(digest))
	if !ok {
		t.Fatal("could not store projection")
	}
	offsets, targets, _ := compiled.CSR()
	targets[0] = 2
	if !compiled.ReplaceCSR(offsets, targets) {
		t.Fatal("could not change original graph")
	}
	if outside, valid := projection.HasOutsideEntry(1, 3); !valid || outside {
		t.Fatalf("stored graph changed after refinement: outside=%v valid=%v", outside, valid)
	}
}

func TestSourceProjectionDoesNotCacheLiveReader(t *testing.T) {
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]source.Line{"MAIN.ERB": {{Text: "@MAIN", Active: true, ID: 1}}}}
	ctx := graph.NewContext(source.CompileDeclarations(reader))
	defer ctx.Release()
	c := graph.CFGCertificate{Authority: NewCFGAuthority(ctx, nil), NamePolicy: ctx.NamePolicy(), SyntaxPolicy: policy.DefaultSyntaxPolicy(), Nodes: []graph.Node{{Source: "GOTO INSIDE"}, {Source: "FOR I,0,2"}, {Source: "$INSIDE"}, {Source: "NEXT"}}}
	if !SourceProjectionHasOutsideEntry(c, 1, 3) {
		t.Fatal("missed outside entry")
	}
	digest := sourceProjectionDigest(c)
	if _, ok := ctx.CachedSourceProjection(c.Authority, digest, summaryauth.IssueCFGTopologyProof(digest)); ok {
		t.Fatal("cached graph for live source reader")
	}
}

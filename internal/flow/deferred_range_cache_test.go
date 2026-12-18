package flow

import (
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowproof "github.com/prepaser/eracheck/internal/flow/internal/proof"
	proofloop "github.com/prepaser/eracheck/internal/proofkernel/loop"
	"github.com/prepaser/eracheck/internal/proofpolicy"

	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func gateCacheFixture(tb testing.TB) *projectIR {
	tb.Helper()
	root := tb.TempDir()
	var text strings.Builder
	for i := 0; i < 16; i++ {
		fmt.Fprintf(&text, "@F_%d(ARG)\n#FUNCTION\nIF ARG == 0\nRETURNF 1\nELSE\nRETURNF 0\nENDIF\n", i)
	}
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(text.String()), 0o600); err != nil {
		tb.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		tb.Fatal(err)
	}
	policy := proofpolicy.Names(loaded.Project.LoaderFacts().Runtime)
	p := &projectIR{
		loadedSources:     loaded.Project.SourceView(),
		namePolicy:        policy,
		functions:         map[string]flowir.Function{},
		returnRegionPlans: map[string]*flowproof.ReturnRegionPlan{},
		returnRegionGates: map[string]proofloop.ReturnRegionsGate{},
	}
	for _, source := range p.loadedSources {
		for _, line := range source.Lines {
			statement := source.StatementAt(line.Statement)
			if statement.Kind != model.StatementFunction {
				continue
			}
			name := statement.Name
			name, ok := policy.NormalizeDefinition(pkpolicy.NameFunctions, name)
			if !ok {
				continue
			}
			p.functions[name] = flowir.Function{Name: name, At: flowir.Location{File: source.Path, Line: int(line.Line)}, Definite: true}
			p.returnRegionPlans[name] = nil
		}
	}
	return p
}

func legacyPrepareRegionGates(p *projectIR) {
	for name := range p.returnRegionPlans {
		function := p.functions[name]
		for _, source := range p.loadedSources {
			if source.Path != function.At.File {
				continue
			}
			view := &flowcertificate.ForSourceView{File: source, FilePolicy: p.namePolicy, Context: p.VerificationContext()}
			view.Compile()
			if view.Compiled == nil {
				continue
			}
			var statement uint64
			for _, line := range source.Lines {
				if int(line.Line) == function.At.Line && line.Analyze {
					statement = uint64(line.Statement)
					break
				}
			}
			normalized, ok := p.namePolicy.Normalize(pkpolicy.NameFunctions, name)
			if !ok {
				continue
			}
			identity := proofloop.ReturnRegionIdentity{File: source.Path, Name: normalized, Snapshot: view.Compiled.Digest(), Statement: statement}
			gate, ok := view.Compiled.ProjectReturnRegionGate(name)
			if ok && gate.ValidForIdentity(identity) {
				key := flowir.StateName(p.namePolicy, pkpolicy.NameFunctions, name)
				p.returnRegionGates[key] = gate
				plan := p.returnRegionPlans[key]
				if plan == nil {
					plan = &flowproof.ReturnRegionPlan{}
					p.returnRegionPlans[key] = plan
				}
				plan.Identity = identity
			}
		}
	}
}

func TestReturnRegionFileCacheParity(t *testing.T) {
	p := gateCacheFixture(t)
	legacyPrepareRegionGates(p)
	want := p.returnRegionGates
	p.returnRegionGates = map[string]proofloop.ReturnRegionsGate{}
	p.PrepareReturnRegionGates()
	if len(want) != 16 || !reflect.DeepEqual(want, p.returnRegionGates) {
		t.Fatal("file-local reuse changed source capabilities")
	}
	for name, gate := range p.returnRegionGates {
		if !gate.ValidForIdentity(p.returnRegionPlans[name].Identity) {
			t.Fatalf("missing resolved identity for %s", name)
		}
	}
}

func BenchmarkReturnRegionSourceReuse(b *testing.B) {
	for _, grouped := range []bool{false, true} {
		b.Run(fmt.Sprint(grouped), func(b *testing.B) {
			p := gateCacheFixture(b)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if grouped {
					p.PrepareReturnRegionGates()
				} else {
					legacyPrepareRegionGates(p)
				}
			}
		})
	}
}

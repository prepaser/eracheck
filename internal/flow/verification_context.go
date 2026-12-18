package flow

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func (p *projectIR) VerificationContext() *graph.Context {
	if p == nil {
		return nil
	}
	if p.verificationContextReady {
		return p.verificationContext
	}
	p.verificationContextReady = true
	p.verificationContext = graph.NewContext(proofsource.CompileDeclarationSnapshot(flowcertificate.ProjectSourceReader{Sources: p.loadedSources, Runtime: p.runtime, CustomBuiltins: p.options.Builtins}, p.namePolicy))
	if p.runtimeProof != nil {
		p.runtimeProof.Context = p.verificationContext
		catalog := p.verificationContext.SourceCatalog()
		p.runtimeProof.BindVariableShapeCatalog(catalog, !p.sourcesIncomplete)
		if authority, ok := catalog.IssueFunctionShadowAuthority(); ok {
			p.runtimeProof.FunctionShadowAuthority = &authority
		}
		p.runtimeProof.BindSourceCatalogArrayAuthorities(catalog)
	}
	return p.verificationContext
}

func (p *projectIR) ReleaseVerificationContext() {
	if p == nil || p.verificationContext == nil {
		return
	}
	p.verificationContext.Release()
	p.verificationContext = nil
	if p.runtimeProof != nil {
		p.runtimeProof.FunctionShadowAuthority = nil
	}
}

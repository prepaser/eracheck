package engine

import "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

func graphFunctionSource(function SummaryFunction) graph.FunctionSource {
	function = normalizeSummaryParameterMetadata(function)
	result := graph.FunctionSource{
		NameKey: summaryFunctionDefinitionKey(function), Profile: function.Profile, Debug: function.Debug,
		RequireSourceDeclarations: function.RequireSourceDeclarations, NamePolicy: function.NamePolicy, SyntaxPolicy: function.SyntaxPolicy,
		DefinitionIdentity: function.DefinitionIdentity, CFGIdentity: function.CFG.FunctionIdentity,
		CFGNamePolicy: function.CFG.NamePolicy, CFGSyntaxPolicy: function.CFG.SyntaxPolicy,
		ContextRevision: function.ContextRevision, Header: function.Header, ReturnDirective: function.ReturnDirective, StringReturn: function.StringReturn,
		Parameters: function.Parameters, RefParameters: function.RefParameters, ParameterDefaults: function.ParameterDefaults, ParameterOptional: function.ParameterOptional,
		Declarations: function.Declarations, DefinitionEndLine: function.DefinitionEndLine, SourceLineCount: function.SourceLineCount,
		Lines: function.SourceLines, GlobalDeclarations: function.GlobalDeclarations, Catalog: summaryFunctionCatalog(function), Nodes: function.CFG.Nodes,
		ClosedProfile: function.CFG.ClosedProfile, Available: function.CFG.Available,
	}
	result.ParameterTargets = function.ParameterTargets
	return result
}

func graphFunctionContext(function SummaryFunction) graph.FunctionSource {
	return graph.FunctionSource{NameKey: summaryFunctionDefinitionKey(function), NamePolicy: function.NamePolicy, SyntaxPolicy: function.SyntaxPolicy, Profile: function.Profile, Debug: function.Debug, Catalog: summaryFunctionCatalog(function)}
}

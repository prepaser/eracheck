package certificate

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func runtimeERDNameCatalog(semantic model.SemanticResult, loader model.LoaderFacts, engine string) (proofsource.ERDNameCatalog, bool) {
	if !strings.EqualFold(strings.TrimSpace(engine), "emuera-em") || loader.Runtime.UseERD == model.TriDisabled || loader.Runtime.UseERD == model.TriUnknown && loader.Runtime.Loaded {
		return proofsource.ERDNameCatalog{}, false
	}
	policy := proofsource.ERDNamePolicyFold
	if loader.Runtime.Loaded && loader.Runtime.IgnoreCase == model.TriDisabled {
		policy = proofsource.ERDNamePolicyExact
	}
	capabilities := make([]proofsource.ERDNameCapability, 0)
	for key, table := range loader.ERDNameTables.Tables {
		if key.Variable == "" || table.Ambiguous || len(table.Sources) == 0 {
			continue
		}
		for _, declaration := range semantic.Globals {
			if declaration.Count != 1 || !declaration.Known || declaration.UnknownArray || !erdVariableMatch(table.Variable, declaration.Name, policy) || len(declaration.Evidence) != 1 {
				continue
			}
			evidence := declaration.Evidence[0]
			if evidence.At.File == "" || evidence.At.Line <= 0 || evidence.Source == "" {
				continue
			}
			digest := sha256.Sum256([]byte(evidence.Source))
			declarationWitness := proofsource.ERDDeclarationWitness{Identity: evidence.At.File + ":" + strconv.Itoa(int(evidence.At.Line)), Source: evidence.Source, SHA256: hex.EncodeToString(digest[:]), Name: declaration.Name, Dimensions: append([]int(nil), declaration.Dimensions...), String: declaration.String, Character: declaration.Character}
			sources := make([]proofsource.ERDSourceWitness, len(table.Sources))
			for index, source := range table.Sources {
				sources[index] = proofsource.ERDSourceWitness{Identity: source.Identity, Source: source.Source, SHA256: source.SHA256}
			}
			capability, ok := proofsource.IssueERDNameCapability(proofsource.ERDTableWitness{Variable: table.Variable, Dimension: table.Dimension, Explicit: table.Explicit, CaseSensitive: table.CaseSensitive, Sources: sources, ContinuationReplacement: table.ContinuationReplacement, ContinuationReplacementKnown: table.ContinuationReplacementKnown, FullSpaceEnabled: table.FullSpace != model.TriDisabled, FullSpaceKnown: table.FullSpace != model.TriUnknown, Markers: pkpolicy.SourceMarkersModern, Debug: loader.Debug}, declarationWitness, pkvalue.EngineEmueraEM, policy)
			if ok {
				capabilities = append(capabilities, capability)
			}
		}
	}
	catalog, ok := proofsource.NewERDNameCatalog(capabilities)
	return catalog, ok && len(capabilities) > 0
}

func erdVariableMatch(table, declaration string, policy proofsource.ERDNamePolicy) bool {
	if policy == proofsource.ERDNamePolicyExact {
		return strings.TrimSpace(table) == strings.TrimSpace(declaration)
	}
	return strings.EqualFold(strings.TrimSpace(table), strings.TrimSpace(declaration))
}

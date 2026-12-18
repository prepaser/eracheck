package certificate

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofpolicy"

	character "github.com/prepaser/eracheck/internal/proofkernel/character"

	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/prepaser/eracheck/internal/contracts"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"

	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type SourceAuthorities struct {
	Reader                  model.IRReader                                  `json:"-"`
	Runtime                 model.RuntimeSettings                           `json:"-"`
	NamePolicy              pkpolicy.NamePolicy                             `json:"-"`
	SyntaxPolicy            pkpolicy.SyntaxPolicy                           `json:"-"`
	Profile                 pkvalue.EngineProfile                           `json:"-"`
	FontSize                int                                             `json:"-"`
	FontSizeKnown           bool                                            `json:"-"`
	Context                 *graph.Context                                  `json:"-"`
	FunctionShadowAuthority *proofsource.FunctionShadowAuthority            `json:"-"`
	CfgAuthority            *graph.CFGAuthority                             `json:"-"`
	Effects                 map[flowir.RuntimeEffectKey]model.RuntimeEffect `json:"-"`
	effectsByStatement      map[model.StatementID][]flowir.RuntimeEffectKey
	Evidence                runtimeMutationEvidence                        `json:"-"`
	Catalog                 proofsource.CharacterCatalog                   `json:"-"`
	ExistCSV                proofsource.ExistCSVCapability                 `json:"-"`
	HasExistCSV             bool                                           `json:"-"`
	GameBase                proofsource.GameBaseDefaultCharacterWitness    `json:"-"`
	GameBaseValue           proofsource.GameBaseDefaultCharacterCapability `json:"-"`
	ExistVars               proofsource.ExistVarCatalog                    `json:"-"`
	Erd                     proofsource.ERDNameCatalog                     `json:"-"`
	HasERD                  bool                                           `json:"-"`
	CFLAGKeyAmbiguous       bool                                           `json:"-"`
	characterKeysMu         sync.Mutex
	characterKeys           map[string]characterKeyTable
	evaluationContexts      sync.Map
	callAdmissions          sync.Map
	dynamicCalls            sync.Map
	CSVNames                model.NameTables `json:"-"`
	arrays                  map[string]proofsource.ArrayDeclarationWitness
	variableShapes          *lazyVariableShapes
	VariableSizeCatalog     pkclaims.VariableSizeCatalog `json:"-"`
	variableSizeFacts       model.VariableSizeFacts
	localArrays             map[string]bool
	arrayOwners             map[string]uint8
	globalCharacterMetadata flowvalue.Value
	localCharacterMetadata  map[string]flowvalue.Value
}

type characterKeyTable struct {
	keys  proofsource.CharacterKeys
	known bool
}

func (c *SourceAuthorities) CharacterKey(table, key string) (bool, bool) {
	_, exists, known := c.CharacterKeyIndex(table, key)
	return exists, known
}

func (c *SourceAuthorities) CharacterKeyIndex(table, key string) (int, bool, bool) {
	entry := c.characterKeyTable(table)
	if !entry.known {
		return 0, false, false
	}
	index, exists := entry.keys.Lookup(key)
	return index, exists, true
}

func (c *SourceAuthorities) CharacterKeysEmpty(table string) bool {
	entry := c.characterKeyTable(table)
	return entry.known && entry.keys.Empty()
}

func (c *SourceAuthorities) characterKeyTable(table string) characterKeyTable {
	c.characterKeysMu.Lock()
	defer c.characterKeysMu.Unlock()
	entry, cached := c.characterKeys[table]
	if !cached {
		if table == "RELATION" {
			entry.keys, entry.known = proofsource.CharacterRelationKeys(c.Catalog)
		} else if table == "CFLAG" {
			sourceTable, found := c.CSVNames.Table(table, 0)
			if !c.CFLAGKeyAmbiguous && (found && sourceTable.Size > 0 || !found && len(c.Catalog.CFLAGAliases) == 0) {
				entry.keys, entry.known = proofsource.CharacterCFLAGKeys(c.Catalog, sourceTable.Size)
			}
		} else if sourceTable, ok := c.CSVNames.Table(table, 0); ok && sourceTable.Size > 0 && !sourceTable.Ambiguous && !sourceTable.SourceAmbiguous && sourceTable.ContinuationReplacementKnown && sourceTable.ContinuationReplacement == " " {
			sources := make([]proofsource.CharacterAliasSource, len(sourceTable.Sources))
			for i, source := range sourceTable.Sources {
				sources[i] = proofsource.CharacterAliasSource{Identity: source.Identity, Source: source.Source, SHA256: source.SHA256}
			}
			entry.keys, entry.known = proofsource.CharacterCSVKeys(sources, table, c.Catalog.FullSpace, c.Catalog.Markers, c.Catalog.Debug, sourceTable.Size)
		} else if !ok && c.CSVNames.Complete {
			entry.known = true
		}
		if c.characterKeys == nil {
			c.characterKeys = make(map[string]characterKeyTable)
		}
		c.characterKeys[table] = entry
	}
	return entry
}

func (c *SourceAuthorities) CertificateReader() model.IRReader {
	if c == nil {
		return model.IRReader{}
	}
	return c.Reader
}

func (c *SourceAuthorities) CertificateNamePolicy() pkpolicy.NamePolicy {
	if c == nil {
		return pkpolicy.NamePolicy{}
	}
	return c.NamePolicy
}

func (c *SourceAuthorities) CertificateSyntaxPolicy() pkpolicy.SyntaxPolicy {
	if c == nil {
		return pkpolicy.SyntaxPolicy{}
	}
	return c.SyntaxPolicy
}

func (c *SourceAuthorities) CertificateRandCompatibility() (bool, bool) {
	if c == nil || !c.Runtime.Loaded {
		return false, false
	}
	return c.Runtime.CompatiRAND == model.TriEnabled, c.Runtime.CompatiRAND.Known()
}

func (c *SourceAuthorities) CertificateSPCharacters() (bool, bool) {
	if c == nil || !c.Runtime.Loaded || c.Context == nil {
		return false, false
	}
	enabled, known := c.Context.SourceCatalog().SPCharactersEnabled()
	if !known || !c.Runtime.SPCharacters.Known() || enabled != (c.Runtime.SPCharacters == model.TriEnabled) {
		return false, false
	}
	return enabled, true
}

func (c *SourceAuthorities) CertificateSPCharactersContext() (bool, bool, string) {
	enabled, known := c.CertificateSPCharacters()
	if !known {
		return false, false, ""
	}
	return enabled, true, c.Context.SourceCatalog().SourceRevision()
}

func (c *SourceAuthorities) CertificateArrayDeclaration(owner, name string) (proofsource.ArrayDeclarationWitness, bool) {
	return c.SummaryArrayDeclaration(owner, name)
}

func (c *SourceAuthorities) CertificateEvaluationContext(owner string) (string, string, bool) {
	value, known := c.evaluationContext(owner)
	return value.digest, value.identity, known
}

func (c *SourceAuthorities) CertificateSourceMethodType(owner string) (pkvalue.ValueKind, int, bool) {
	value, known := c.evaluationContext(owner)
	return value.methodResult, value.arity, known && value.methodResult != pkvalue.UnknownValue
}

func (c *SourceAuthorities) evaluationContext(owner string) (evaluationContextValue, bool) {
	if c == nil || c.CfgAuthority == nil {
		return evaluationContextValue{}, false
	}
	authority := c.CfgAuthority
	catalog := authority.Catalog()
	private := authority.Valid() && catalog != nil && catalog.HasPrivateSnapshot()
	key := evaluationContextKey{authority: authority, owner: owner}
	if private {
		if cached, ok := c.evaluationContexts.Load(key); ok {
			value := cached.(evaluationContextValue)
			if authority.Valid() && authority.Catalog() == catalog && authority.SourceDigest() == value.digest &&
				authority.FunctionAvailability().Compatible(&value.availability) {
				return value, true
			}
			return evaluationContextValue{}, false
		}
	}
	function, ok := pksummary.CurrentSourceFunction(authority, owner)
	if !ok {
		return evaluationContextValue{}, false
	}
	value := evaluationContextValue{digest: authority.SourceDigest(), identity: function.CFG.FunctionIdentity, arity: len(function.Parameters)}
	switch function.ReturnDirective {
	case "#FUNCTION":
		value.methodResult = pkvalue.IntegerValue
	case "#FUNCTIONS":
		value.methodResult = pkvalue.StringValue
	}
	if private && authority.Valid() && authority.Catalog() == catalog {
		value.availability = *authority.FunctionAvailability()
		c.evaluationContexts.Store(key, value)
	}
	return value, true
}

type evaluationContextKey struct {
	authority *graph.CFGAuthority
	owner     string
}

type evaluationContextValue struct {
	digest       string
	identity     string
	availability proofsource.FunctionAvailability
	methodResult pkvalue.ValueKind
	arity        int
}

type callAdmissionValue struct {
	digest       string
	signature    pksummary.SourceCallAdmission
	availability proofsource.FunctionAvailability
}

func (c *SourceAuthorities) CertificateCallAdmission(target string) (pksummary.SourceCallAdmission, bool) {
	if c == nil || c.CfgAuthority == nil {
		return pksummary.SourceCallAdmission{}, false
	}
	authority := c.CfgAuthority
	catalog := authority.Catalog()
	private := authority.Valid() && catalog != nil && catalog.HasPrivateSnapshot()
	key := evaluationContextKey{authority: authority, owner: target}
	if private {
		if cached, ok := c.callAdmissions.Load(key); ok {
			value := cached.(callAdmissionValue)
			if authority.Valid() && authority.Catalog() == catalog && authority.SourceDigest() == value.digest &&
				authority.FunctionAvailability().Compatible(&value.availability) {
				return value.signature.Clone(), true
			}
			return pksummary.SourceCallAdmission{}, false
		}
	}
	signature, known := pksummary.SourceCallAdmissionSignature(authority, target)
	if !known {
		return pksummary.SourceCallAdmission{}, false
	}
	if private && authority.Valid() && authority.Catalog() == catalog {
		c.callAdmissions.Store(key, callAdmissionValue{digest: authority.SourceDigest(), signature: signature.Clone(), availability: *authority.FunctionAvailability()})
	}
	return signature, true
}

func (c *SourceAuthorities) CertificateCallSignature(target string) ([]pkvalue.ValueKind, bool, bool) {
	signature, known := c.CertificateCallAdmission(target)
	if !known || slices.Contains(signature.Refs, true) {
		return nil, false, false
	}
	return signature.Kinds, signature.Method, true
}

func (c *SourceAuthorities) CertificateStatementEvaluationContext(owner string, statement model.StatementID) (string, string, bool) {
	digest, identity, known := c.CertificateEvaluationContext(owner)
	if known || c == nil || c.CfgAuthority == nil || !c.CfgAuthority.Valid() {
		return digest, identity, known
	}
	catalog := c.CfgAuthority.Catalog()
	snapshot, ok := catalog.InspectEventStatementSnapshot(owner, uint64(statement))
	if !ok || !snapshot.Valid() || !c.CfgAuthority.Valid() || c.CfgAuthority.Catalog() != catalog {
		return "", "", false
	}
	header := snapshot.Header()
	return c.CfgAuthority.SourceDigest(), snapshot.Identity() + ":" + strconv.Itoa(int(header.Line)) + ":" + strings.TrimSpace(header.Text), true
}

func (c *SourceAuthorities) CertificateSourceFunction(owner string) (pksummary.SummaryFunction, bool) {
	if c == nil || c.CfgAuthority == nil {
		return pksummary.SummaryFunction{}, false
	}
	return pksummary.CurrentSourceFunction(c.CfgAuthority, owner)
}

func newRuntimeProofContext(
	reader model.IRReader,
	effects []model.RuntimeEffect,
	semantic model.SemanticResult,
	loader model.LoaderFacts,
	engine ...string,
) *SourceAuthorities {
	return NewRuntimeProofContextWithPolicy(reader, effects, semantic, loader, proofpolicy.Names(loader.Runtime), engine...)
}

func NewRuntimeProofContextWithPolicy(
	reader model.IRReader,
	effects []model.RuntimeEffect,
	semantic model.SemanticResult,
	loader model.LoaderFacts,
	policy pkpolicy.NamePolicy,
	engine ...string,
) *SourceAuthorities {
	profile := pkvalue.EngineCommon
	if len(engine) > 0 {
		profile = ProofEngineProfile(engine[0])
	}
	context := &SourceAuthorities{
		Reader: reader, Runtime: loader.Runtime, NamePolicy: policy, SyntaxPolicy: proofpolicy.Syntax(loader.Runtime, loader.Debug), Profile: profile, Evidence: newRuntimeMutationEvidence(reader, semantic, policy),
		Catalog: runtimeCharacterCatalog(loader), GameBase: runtimeGameBaseDefaultCharacter(loader),
	}
	context.FontSize, context.FontSizeKnown = loader.Runtime.EffectiveFontSize()
	context.CSVNames = loader.CSVNameTables
	if table, ok := loader.CSVNameTables.Table("CFLAG", 0); ok {
		context.CFLAGKeyAmbiguous = table.Ambiguous || table.SourceAmbiguous || !table.ContinuationReplacementKnown || table.ContinuationReplacement != " "
	}
	variableSizes := loader.VariableSizeFacts.Bounds
	if variableSizes == nil {
		variableSizes = loader.VariableSizes
	}
	if variableSizes != nil && len(loader.VariableSizeFacts.Unknown) != 0 {
		filtered := make(map[string][]int, len(variableSizes))
		for name, dimensions := range variableSizes {
			if !loader.VariableSizeFacts.Unknown[name] {
				filtered[name] = dimensions
			}
		}
		variableSizes = filtered
	}
	context.VariableSizeCatalog = pkclaims.NewVariableSizeCatalogWithAvailability(variableSizes, loader.VariableSizeFacts.Forbidden, loader.VariableSizeFacts.Unknown)
	context.variableSizeFacts = model.VariableSizeFacts{
		Bounds: maps.Clone(loader.VariableSizeFacts.Bounds), Forbidden: maps.Clone(loader.VariableSizeFacts.Forbidden),
		Unknown: maps.Clone(loader.VariableSizeFacts.Unknown), Ambiguous: maps.Clone(loader.VariableSizeFacts.Ambiguous),
	}
	context.ExistCSV, context.HasExistCSV = issueExistCSVCapability(context.Catalog)
	context.arrays, context.localArrays = runtimeSummaryArrayDeclarations(reader, semantic, policy)
	context.IndexCharacterArrays(semantic)
	context.arrayOwners = make(map[string]uint8, len(semantic.Functions))
	for _, function := range semantic.Functions {
		name := flowir.StateName(policy, pkpolicy.NameFunctions, function.Name)
		if function.Ambiguous || function.Duplicate || context.arrayOwners[name] != 0 {
			context.arrayOwners[name] = 2
		} else {
			context.arrayOwners[name] = 1
		}
	}
	if len(engine) > 0 && strings.EqualFold(strings.TrimSpace(engine[0]), "emuera-em") {
		if policy.Equal(pkpolicy.NameVariables, "a", "A") {
			context.ExistVars = runtimeExistVarCatalog(semantic)
		}
		context.Erd, context.HasERD = runtimeERDNameCatalog(semantic, loader, engine[0])
	}
	context.GameBaseValue, _ = proofsource.IssueGameBaseDefaultCharacterCapability(context.GameBase)
	authenticated := authenticateRuntimeEffects(reader, effects, context.Evidence, context.Catalog, context.GameBase)
	context.Effects = make(map[flowir.RuntimeEffectKey]model.RuntimeEffect, len(authenticated))
	for _, effect := range authenticated {
		context.Effects[flowir.RuntimeEffectKey{Statement: effect.Statement, Site: effect.Site, Family: effect.Family}] = effect
	}
	context.effectsByStatement = indexRuntimeEffects(context.Effects)
	return context
}

func (c *SourceAuthorities) VariableDisabledOrAmbiguous(key string) bool {
	return c.variableSizeFacts.Forbidden[key] || c.variableSizeFacts.Ambiguous[key]
}

func (c *SourceAuthorities) UsesDefaultVariableSize(name string) bool {
	if c == nil || c.variableSizeFacts.Bounds == nil {
		return false
	}
	key, ok := c.NamePolicy.Normalize(pkpolicy.NameVariables, name)
	if !ok || c.variableSizeFacts.Unknown[key] || c.variableSizeFacts.Forbidden[key] {
		return false
	}
	_, present := c.variableSizeFacts.Bounds[key]
	return !present
}

func indexRuntimeEffects(effects map[flowir.RuntimeEffectKey]model.RuntimeEffect) map[model.StatementID][]flowir.RuntimeEffectKey {
	index := make(map[model.StatementID][]flowir.RuntimeEffectKey)
	for key := range effects {
		index[key.Statement] = append(index[key.Statement], key)
	}
	for _, keys := range index {
		slices.SortFunc(keys, func(left, right flowir.RuntimeEffectKey) int {
			if left.Site != right.Site {
				return cmp.Compare(left.Site, right.Site)
			}
			return cmp.Compare(left.Family, right.Family)
		})
	}
	return index
}

func (c *SourceAuthorities) StatementEffects(statement model.StatementID) []flowir.RuntimeEffectKey {
	if c.effectsByStatement != nil {
		return c.effectsByStatement[statement]
	}
	return indexRuntimeEffects(c.Effects)[statement]
}

func (c *SourceAuthorities) IndexCharacterArrays(semantic model.SemanticResult) {
	localNames := map[string][]string{}
	localFacts := map[string]flowvalue.Env{}
	globalFacts := flowvalue.Env{}
	for _, global := range semantic.Globals {
		if declarationEvidenceHasCharacterData(global.Evidence, c.NamePolicy) {
			name := flowir.StateName(c.NamePolicy, pkpolicy.NameVariables, global.Name)
			globalFacts[name] = flowvalue.CharacterArrayDeclarationRank(global.Count, global.UnknownArray, global.Dimensions)
		}
	}
	for _, variable := range semantic.Variables {
		if variable.Scope != model.VariableGlobal && declarationEvidenceHasCharacterData(variable.Evidence, c.NamePolicy) {
			owner := flowir.StateName(c.NamePolicy, pkpolicy.NameFunctions, variable.Function)
			name := flowir.StateName(c.NamePolicy, pkpolicy.NameVariables, variable.Name)
			localNames[owner] = append(localNames[owner], name)
			if localFacts[owner] == nil {
				localFacts[owner] = flowvalue.Env{}
			}
			if _, duplicate := localFacts[owner][name]; duplicate {
				localFacts[owner][name] = flowvalue.Constant(0)
			} else {
				localFacts[owner][name] = flowvalue.CharacterArrayDeclarationRank(variable.Count, variable.UnknownArray, variable.Dimensions)
			}
		}
	}
	c.globalCharacterMetadata = characterArrayMetadataValue(globalFacts)
	c.localCharacterMetadata = map[string]flowvalue.Value{}
	shadows := map[string][]string{}
	for identity := range c.localArrays {
		owner, name, ok := strings.Cut(identity, "\x00")
		if _, shadowsCharacterArray := globalFacts[name]; ok && shadowsCharacterArray {
			shadows[owner] = append(shadows[owner], name)
		}
	}
	for owner := range localNames {
		if _, ok := shadows[owner]; !ok {
			shadows[owner] = nil
		}
	}
	for owner, names := range shadows {
		facts := flowvalue.CloneEnv(globalFacts)
		for _, name := range names {
			delete(facts, name)
		}
		for _, name := range localNames[owner] {
			facts[name] = localFacts[owner][name]
		}
		metadata := characterArrayMetadataValue(facts)
		if metadata.Metadata != c.globalCharacterMetadata.Metadata {
			c.localCharacterMetadata[owner] = metadata
		}
	}
}

func characterArrayMetadataValue(facts flowvalue.Env) flowvalue.Value {
	if len(facts) == 0 {
		return flowvalue.Value{}
	}
	value := flowvalue.Constant(1)
	value.Metadata = &flowvalue.AbstractValueMetadata{Facts: facts}
	return value
}

func characterArrayMetadataContains(metadata flowvalue.Value, name string) bool {
	if metadata.Metadata == nil {
		return false
	}
	_, ok := metadata.Metadata.Facts[flowir.Key(name)]
	return ok
}

func (c *SourceAuthorities) CharacterArrayMetadata(owner string) (flowvalue.Value, bool) {
	if c == nil {
		return flowvalue.Value{}, false
	}
	if metadata, ok := c.localCharacterMetadata[flowir.StateName(c.NamePolicy, pkpolicy.NameFunctions, owner)]; ok {
		return metadata, true
	}
	return c.globalCharacterMetadata, c.globalCharacterMetadata.Metadata != nil
}

func declarationEvidenceHasCharacterData(evidence []model.DeclarationEvidence, policy pkpolicy.NamePolicy) bool {
	for _, item := range evidence {
		if model.ParseDeclarationWithPolicy(item.Source, flowir.DeclarationSyntaxPolicy(policy)).Has(model.DeclarationCharaData) {
			return true
		}
	}
	return false
}

func (c *SourceAuthorities) CharacterArrayNames(owner string) []string {
	metadata, ok := c.CharacterArrayMetadata(owner)
	if !ok || metadata.Metadata == nil {
		return nil
	}
	names := make([]string, 0, len(metadata.Metadata.Facts))
	for name := range metadata.Metadata.Facts {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func runtimeSummaryArrayDeclarations(reader model.IRReader, semantic model.SemanticResult, policies ...pkpolicy.NamePolicy) (map[string]proofsource.ArrayDeclarationWitness, map[string]bool) {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	arrays := map[string]proofsource.ArrayDeclarationWitness{}
	localNames := map[string]bool{}
	add := func(owner, name string, ref, stringType, unknown, known bool, count int, dimensions []int, evidence []model.DeclarationEvidence) {
		identity := flowir.StateName(policy, pkpolicy.NameFunctions, owner) + "\x00" + flowir.StateName(policy, pkpolicy.NameVariables, name)
		if owner != "" {
			localNames[identity] = true
		}
		if ref || unknown || count != 1 || len(evidence) != 1 {
			return
		}
		item := evidence[0]
		if item.Source == "" || item.At.File == "" || item.At.Line <= 0 {
			return
		}
		characterData := model.ParseDeclarationWithPolicy(item.Source, flowir.DeclarationSyntaxPolicy(policy)).Has(model.DeclarationCharaData)
		if characterData {
			if len(dimensions) == 0 {
				var valid bool
				dimensions, valid = literalCharacterArrayDimensions(item.Source, policy)
				if !valid {
					return
				}
			}
			if len(dimensions) == 0 || len(dimensions) > 2 {
				return
			}
		} else if !known || len(dimensions) == 0 || len(dimensions) > 3 {
			return
		}
		for _, size := range dimensions {
			if size <= 0 {
				return
			}
		}
		digest := sha256.Sum256([]byte(item.Source))
		witness := proofsource.ArrayDeclarationWitness{
			Source: item.Source, File: item.At.File, Line: item.At.Line,
			Name: name, Dimension: len(dimensions), Size: dimensions[0], Dimensions: append([]int(nil), dimensions...), Digest: hex.EncodeToString(digest[:]),
			String: stringType, CharacterData: characterData,
		}
		if stringType {
			parsedName, parsedDimensions, parsedString, valid := proofsource.ArrayDeclarationWithEvidenceType(item.Source, nil, policy)
			if !valid || !parsedString || !policy.Equal(pkpolicy.NameVariables, parsedName, name) || !slices.Equal(parsedDimensions, dimensions) {
				return
			}
		} else if !proofsource.CertifiesArrayAggregateDeclaration(witness) {
			return
		}
		arrays[identity] = witness
	}
	for _, global := range semantic.Globals {
		add("", global.Name, false, global.String, global.UnknownArray, global.Known, global.Count, global.Dimensions, global.Evidence)
	}
	for _, variable := range semantic.Variables {
		if variable.Scope == model.VariableGlobal {
			continue
		}
		evidence := variable.Evidence
		if record, ok := reader.Statement(variable.Statement); ok {
			at := variable.At
			at.Line, at.Column = int(record.Location.Line), int(record.Location.Column)
			if len(evidence) == 0 {
				evidence = []model.DeclarationEvidence{{At: at, Source: reader.Text(record.Text)}}
			} else if evidence[0].At.File == "" || evidence[0].At.Line <= 0 {
				evidence[0].At = at
			}
		}
		add(variable.Function, variable.Name, variable.Ref, variable.String, variable.UnknownArray, true, variable.Count, variable.Dimensions, evidence)
	}
	return arrays, localNames
}

func (c *SourceAuthorities) DeclarationCatalog() *proofsource.DeclarationCatalog {
	if c == nil {
		return nil
	}
	return c.Context.SourceCatalog()
}

func (c *SourceAuthorities) CertificateArrayCatalogDigest() string {
	catalog := c.DeclarationCatalog()
	if catalog == nil {
		return ""
	}
	return catalog.SourceRevision()
}

func (c *SourceAuthorities) BindSourceCatalogArrayAuthorities(catalog *proofsource.DeclarationCatalog) {
	if c == nil || catalog == nil {
		return
	}
	for identity, witness := range c.arrays {
		owner, _, ok := strings.Cut(identity, "\x00")
		if !ok {
			delete(c.arrays, identity)
			continue
		}
		authority, authorized := catalog.IssueArrayDeclaration(owner, witness)
		if !authorized {
			delete(c.arrays, identity)
			continue
		}
		witness.SourceAuthority = &authority
		witness.File, witness.Line = authority.Location()
		c.arrays[identity] = witness
	}
}

func literalCharacterArrayDimensions(source string, policy pkpolicy.NamePolicy) ([]int, bool) {
	declaration := model.ParseDeclarationWithPolicy(source, flowir.DeclarationSyntaxPolicy(policy))
	if !declaration.Has(model.DeclarationCharaData) || declaration.DimensionCount == 0 {
		return nil, false
	}
	dimensions := make([]int, 0, declaration.DimensionCount)
	valid := true
	declaration.EachDimension(func(source string) bool {
		dimension, err := strconv.Atoi(strings.TrimSpace(source))
		if err != nil || dimension <= 0 {
			valid = false
			return false
		}
		dimensions = append(dimensions, dimension)
		return true
	})
	return dimensions, valid && len(dimensions) == declaration.DimensionCount
}

func (c *SourceAuthorities) SummaryArrayDeclaration(owner, name string) (proofsource.ArrayDeclarationWitness, bool) {
	if c == nil {
		return proofsource.ArrayDeclarationWitness{}, false
	}
	ownerKey := flowir.StateName(c.NamePolicy, pkpolicy.NameFunctions, owner)
	nameKey := flowir.StateName(c.NamePolicy, pkpolicy.NameVariables, name)
	if owner != "" && c.arrayOwners[ownerKey] != 1 {
		return proofsource.ArrayDeclarationWitness{}, false
	}
	identity := ownerKey + "\x00" + nameKey
	if owner != "" && c.localArrays[identity] {
		witness, ok := c.arrays[identity]
		return witness, ok
	}
	witness, ok := c.arrays["\x00"+nameKey]
	return witness, ok
}

func runtimeExistVarCatalog(semantic model.SemanticResult) proofsource.ExistVarCatalog {
	evidence := make([]proofsource.ExistVarDeclarationEvidence, 0, len(semantic.Globals))
	for _, global := range semantic.Globals {
		if global.Count != 1 || !global.Known || global.UnknownArray || len(global.Evidence) != 1 {
			continue
		}
		if _, system := contracts.SystemVariable(global.Name); system {
			continue
		}
		declaration := global.Evidence[0]
		digest := sha256.Sum256([]byte(declaration.Source))
		evidence = append(evidence, proofsource.ExistVarDeclarationEvidence{
			Identity: declaration.At.File + ":" + strconv.Itoa(declaration.At.Line),
			Source:   declaration.Source, SHA256: hex.EncodeToString(digest[:]), Name: global.Name,
		})
	}
	catalog, _ := proofsource.NewExistVarCatalog(evidence)
	return catalog
}

func authenticatedRuntimeEffects(
	reader model.IRReader,
	effects []model.RuntimeEffect,
	semantic model.SemanticResult,
	loader model.LoaderFacts,
) []model.RuntimeEffect {
	context := newRuntimeProofContext(reader, effects, semantic, loader)
	out := make([]model.RuntimeEffect, 0, len(context.Effects))
	for _, effect := range effects {
		if authenticated, ok := context.Effects[flowir.RuntimeEffectKey{Statement: effect.Statement, Site: effect.Site, Family: effect.Family}]; ok {
			out = append(out, authenticated)
		}
	}
	return out
}

func authenticateRuntimeEffects(
	reader model.IRReader,
	effects []model.RuntimeEffect,
	evidence runtimeMutationEvidence,
	catalog proofsource.CharacterCatalog,
	gameBase proofsource.GameBaseDefaultCharacterWitness,
) []model.RuntimeEffect {
	if len(effects) == 0 {
		return nil
	}
	out := append([]model.RuntimeEffect(nil), effects...)
	for index := range out {
		effect := &out[index]
		if effect.Family == model.RuntimeEffectCharacter {
			if effect.Operation == model.RuntimeEffectDefaultCharacter {
				authenticateDefaultCharacterEffect(reader, effect, gameBase)
				continue
			}
			authenticateCharacterEffect(reader, effect, catalog)
			continue
		}
		kind, ok := RuntimeMutationKind(effect.Operation)
		if !ok || effect.Status != model.RuntimeEffectCertified {
			continue
		}
		record := reader.StatementRef(effect.Statement)
		if record == nil {
			effect.Status = model.RuntimeEffectUnknown
			continue
		}
		claim := pklineage.RuntimeMutationClaim{
			Source: reader.Text(record.Text), Target: RuntimeMutationTarget(effect.Target), Kind: kind, NamePolicy: evidence.namePolicy,
		}
		verification := pklineage.VerifyRuntimeMutationDetail(
			claim, evidence.Declarations(*effect),
		)
		effect.Status = runtimeMutationStatus(verification.Status)
		effect.TargetString = verification.TargetString
		effect.TargetTypeKnown = verification.TargetTypeKnown
		effect.TargetCertified = verification.TargetCertified
	}
	return out
}

func authenticateDefaultCharacterEffect(reader model.IRReader, effect *model.RuntimeEffect, gameBase proofsource.GameBaseDefaultCharacterWitness) {
	if effect.Status != model.RuntimeEffectCertified {
		return
	}
	record := reader.StatementRef(effect.Statement)
	if record == nil {
		effect.Status = model.RuntimeEffectUnknown
		return
	}
	defaultCharacter, ok := proofsource.VerifyGameBaseDefaultCharacter(gameBase)
	if !ok {
		effect.Status = model.RuntimeEffectUnknown
		return
	}
	delta := 1
	if defaultCharacter > 0 {
		delta = 2
	}
	if !character.VerifyCharacterCount(character.CharacterCountWitness{
		Source: reader.Text(record.Text), Previous: pkvalue.Constant(0), Value: pkvalue.Constant(delta), GameBase: gameBase,
	}) {
		effect.Status = model.RuntimeEffectUnknown
		return
	}
	effect.CharacterDelta = uint8(delta)
}

type runtimeMutationEvidence struct {
	namePolicy pkpolicy.NamePolicy
	Functions  []model.FunctionSymbol                     `json:"-"`
	Locals     map[string][]pklineage.MutationDeclaration `json:"-"`
	Local      map[string]bool                            `json:"-"`
	globals    map[string][]pklineage.MutationDeclaration
}

func newRuntimeMutationEvidence(reader model.IRReader, semantic model.SemanticResult, policies ...pkpolicy.NamePolicy) runtimeMutationEvidence {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	evidence := runtimeMutationEvidence{
		namePolicy: policy,
		Functions:  append([]model.FunctionSymbol(nil), semantic.Functions...),
		Locals:     make(map[string][]pklineage.MutationDeclaration, len(semantic.Variables)),
		Local:      make(map[string]bool, len(semantic.Variables)),
		globals:    make(map[string][]pklineage.MutationDeclaration, len(semantic.Globals)),
	}
	sort.Slice(evidence.Functions, func(i, j int) bool {
		return evidence.Functions[i].Range.Start < evidence.Functions[j].Range.Start
	})
	for _, variable := range semantic.Variables {
		name := RuntimeLocalEvidenceKey(variable.Function, variable.Name, policy)
		evidence.Local[name] = true
		if variable.Count != 1 {
			delete(evidence.Locals, name)
			continue
		}
		if record := reader.StatementRef(variable.Statement); record != nil {
			evidence.Locals[name] = []pklineage.MutationDeclaration{{
				Name: variable.Name, Source: reader.Text(record.Text),
			}}
		}
	}
	for _, variable := range semantic.Globals {
		evidence.globals[flowir.StateName(policy, pkpolicy.NameVariables, variable.Name)] = appendDeclarationEvidence(
			nil, variable.Name, variable.Evidence,
		)
	}
	for name := range semantic.ConditionalGlobals {
		key := flowir.StateName(policy, pkpolicy.NameVariables, name)
		evidence.globals[key] = append(evidence.globals[key], pklineage.MutationDeclaration{Name: name})
	}
	for owner, names := range semantic.ConditionalLocals {
		for name := range names {
			key := RuntimeLocalEvidenceKey(owner, name, policy)
			evidence.Local[key] = true
			evidence.Locals[key] = append(evidence.Locals[key], pklineage.MutationDeclaration{Name: name})
		}
	}
	return evidence
}

func (e runtimeMutationEvidence) Declarations(effect model.RuntimeEffect) []pklineage.MutationDeclaration {
	name := flowir.StateName(e.namePolicy, pkpolicy.NameVariables, effect.Target.Name)
	if name == "" {
		return nil
	}
	local := RuntimeLocalEvidenceKey(e.Owner(effect.Statement), name, e.namePolicy)
	if e.Local[local] {
		return e.Locals[local]
	}
	return e.globals[name]
}

func (e runtimeMutationEvidence) Owner(statement model.StatementID) string {
	index := sort.Search(len(e.Functions), func(i int) bool {
		return e.Functions[i].Range.Start > statement
	}) - 1
	if index < 0 || statement >= e.Functions[index].Range.End {
		return ""
	}
	return flowir.StateName(e.namePolicy, pkpolicy.NameFunctions, e.Functions[index].Name)
}

func RuntimeLocalEvidenceKey(owner, name string, policies ...pkpolicy.NamePolicy) string {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	return flowir.StateName(policy, pkpolicy.NameFunctions, owner) + "\x00" + flowir.StateName(policy, pkpolicy.NameVariables, name)
}

func authenticateCharacterEffect(reader model.IRReader, effect *model.RuntimeEffect, catalog proofsource.CharacterCatalog) {
	if effect.Status != model.RuntimeEffectCertified {
		return
	}
	record := reader.StatementRef(effect.Statement)
	if record == nil {
		effect.Status = model.RuntimeEffectUnknown
		return
	}
	ids, ok := RuntimeCharacterIDs(reader, *record)
	if !ok {
		effect.Status = model.RuntimeEffectUnknown
		return
	}
	status := proofsource.VerifyCharacterEffect(proofsource.CharacterEffectWitness{
		Source: reader.Text(record.Text), Command: reader.Symbol(record.Command), IDs: ids, Catalog: catalog,
	})
	switch status {
	case proofsource.CharacterEffectCertified:
		effect.Status = model.RuntimeEffectCertified
	case proofsource.CharacterEffectRejected:
		effect.Status = model.RuntimeEffectRejected
	default:
		effect.Status = model.RuntimeEffectUnknown
	}
}

func RuntimeCharacterIDs(reader model.IRReader, record model.StatementRecord) ([]int64, bool) {
	detail, ok := reader.StatementDetail(record.Detail)
	if !ok || detail.Operands.Count == 0 {
		return nil, false
	}
	operands := reader.Operands(detail.Operands)
	if len(operands) != int(detail.Operands.Count) {
		return nil, false
	}
	ids := make([]int64, len(operands))
	for index, operand := range operands {
		value, err := strconv.ParseInt(strings.TrimSpace(reader.Text(operand.Text)), 10, 64)
		if err != nil {
			return nil, false
		}
		ids[index] = value
	}
	return ids, true
}

func runtimeCharacterCatalog(loader model.LoaderFacts) proofsource.CharacterCatalog {
	sources := make([]proofsource.CharacterCatalogSource, len(loader.CharacterCatalog.Sources))
	for index, source := range loader.CharacterCatalog.Sources {
		sources[index] = proofsource.CharacterCatalogSource{
			Identity: source.Identity, Source: source.Source, SHA256: source.SHA256, Conditional: source.Conditional,
		}
	}
	aliasSources := make([]proofsource.CharacterAliasSource, len(loader.CharacterCatalog.CFLAGAliases))
	for index, source := range loader.CharacterCatalog.CFLAGAliases {
		aliasSources[index] = proofsource.CharacterAliasSource{Identity: source.Identity, Source: source.Source, SHA256: source.SHA256}
	}
	mode := proofsource.CharacterSPUnknown
	switch loader.SPCharacters {
	case model.TriEnabled:
		mode = proofsource.CharacterSPEnabled
	case model.TriDisabled:
		mode = proofsource.CharacterSPDisabled
	}
	caseMode := proofsource.CharacterCaseInsensitive
	caseModeKnown := loader.CharacterCatalog.IgnoreCaseKnown
	if caseModeKnown {
		switch loader.CharacterCatalog.IgnoreCase {
		case model.TriDisabled:
			caseMode = proofsource.CharacterCaseSensitive
		case model.TriUnknown:
			caseMode = proofsource.CharacterCaseUnknown
		}
	}
	fullSpace := proofsource.CharacterFullSpaceEnabled
	switch loader.CharacterCatalog.SystemAllowFullSpace {
	case model.TriDisabled:
		fullSpace = proofsource.CharacterFullSpaceDisabled
	case model.TriUnknown:
		fullSpace = proofsource.CharacterFullSpaceUnknown
	}
	markers := pkpolicy.SourceMarkersNone
	switch loader.Runtime.Engine {
	case "emuera-em":
		markers = pkpolicy.SourceMarkersModern
	case "emuera-1824":
		markers = pkpolicy.SourceMarkersLegacy
	case "common":
		markers = pkpolicy.SourceMarkersCommon
	}
	return proofsource.CharacterCatalog{
		Sources: sources, CFLAGAliases: aliasSources, CFLAGAliasesKnown: loader.CharacterCatalog.CFLAGAliasesKnown, CFLAGAliasesComplete: loader.CharacterCatalog.CFLAGAliasesComplete, Complete: loader.CharacterCatalog.Complete, SPCharacters: mode,
		CaseMode: caseMode, CaseModeKnown: caseModeKnown, FullSpace: fullSpace, Markers: markers, Debug: loader.Debug,
	}
}

func runtimeGameBaseDefaultCharacter(loader model.LoaderFacts) proofsource.GameBaseDefaultCharacterWitness {
	evidence := loader.GameBaseDefaultChara
	markers := pkpolicy.SourceMarkersNone
	switch evidence.Engine {
	case "emuera-em":
		markers = pkpolicy.SourceMarkersModern
	case "emuera-1824":
		markers = pkpolicy.SourceMarkersLegacy
	case "common":
		markers = pkpolicy.SourceMarkersCommon
	}
	return proofsource.GameBaseDefaultCharacterWitness{
		Identity: evidence.Identity, Source: evidence.Source, SHA256: evidence.SHA256,
		Profile:      ProofEngineProfile(evidence.Engine),
		SyntaxPolicy: pkpolicy.SyntaxPolicy{AllowFullWidthSpace: evidence.FullSpace == model.TriEnabled, Markers: markers, Debug: loader.Debug, Configured: evidence.ContextKnown},
		Replacement:  evidence.Replacement, ContextKnown: evidence.ContextKnown,
	}
}

func RuntimeMutationKind(operation model.RuntimeEffectOperation) (pklineage.RuntimeMutationKind, bool) {
	switch operation {
	case model.RuntimeEffectDirectAssignment:
		return pklineage.RuntimeMutationDirectAssignment, true
	case model.RuntimeEffectNamedSetVar:
		return pklineage.RuntimeMutationNamedSetVar, true
	case model.RuntimeEffectNamedVarSetEx:
		return pklineage.RuntimeMutationNamedVarSetEx, true
	default:
		return 0, false
	}
}

func runtimeMutationStatus(status pklineage.RuntimeMutationStatus) model.RuntimeEffectStatus {
	switch status {
	case pklineage.RuntimeMutationCertified:
		return model.RuntimeEffectCertified
	case pklineage.RuntimeMutationRejected:
		return model.RuntimeEffectRejected
	default:
		return model.RuntimeEffectUnknown
	}
}

func RuntimeMutationTarget(target model.ActualOperand) string {
	switch target.Kind {
	case model.ActualName:
		if target.Exact {
			return target.Name
		}
	case model.ActualElement:
		if target.Exact {
			return target.Name + target.Suffix
		}
	}
	return ""
}

func (c *SourceAuthorities) Source(ir flowir.Statement) string {
	if c == nil {
		return ""
	}
	record := c.Reader.StatementRef(model.StatementID(ir.Index()))
	if record == nil {
		return ""
	}
	return c.Reader.Text(record.Text)
}

func appendDeclarationEvidence(
	out []pklineage.MutationDeclaration,
	name string,
	evidence []model.DeclarationEvidence,
) []pklineage.MutationDeclaration {
	for _, item := range evidence {
		if item.Source == "" {
			continue
		}
		out = append(out, pklineage.MutationDeclaration{Name: name, Source: item.Source})
	}
	return out
}

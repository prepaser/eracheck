package eval

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	proofcontracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"
)

type builtinManifestEntry struct {
	name, kind                               string
	emueraEM, emuera1824                     string
	signature, omission, arguments           string
	result, effect, resourceFamily, transfer string
	stateResults                             *normalizedBuiltinStateResults
	disposition                              string
}

type normalizedBuiltinManifest struct {
	SchemaVersion int                              `json:"schemaVersion"`
	Entries       []normalizedBuiltinManifestEntry `json:"entries"`
}

type normalizedBuiltinManifestEntry struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Signature string `json:"signature"`
	Omission  string `json:"omission"`
	Runtime   struct {
		EmueraEM   string `json:"emueraEM"`
		Emuera1824 string `json:"emuera1824"`
	} `json:"runtime"`
	Overloads []struct {
		Kind      string `json:"kind"`
		Min       int    `json:"min"`
		Max       int    `json:"max"`
		Arguments []struct {
			Type     string `json:"type"`
			Optional bool   `json:"optional"`
		} `json:"arguments"`
	} `json:"overloads"`
	ArgumentPolicy string `json:"argumentPolicy"`
	Result         struct {
		Kind     string `json:"kind"`
		Min      int    `json:"min"`
		Max      int    `json:"max"`
		MinArity int    `json:"minArity"`
		MaxArity int    `json:"maxArity"`
	} `json:"result"`
	Effect         string                         `json:"effect"`
	ResourceFamily string                         `json:"resourceFamily"`
	Transfer       string                         `json:"transfer"`
	StateResults   *normalizedBuiltinStateResults `json:"stateResults,omitempty"`
	Disposition    string                         `json:"disposition"`
}

type normalizedBuiltinStateResults struct {
	Absent  *normalizedBuiltinStateResult `json:"absent,omitempty"`
	Present *normalizedBuiltinStateResult `json:"present,omitempty"`
}

type normalizedBuiltinStateResult struct {
	Kind    string  `json:"kind"`
	Integer *int    `json:"integer,omitempty"`
	String  *string `json:"string,omitempty"`
}

func loadBuiltinManifest(t *testing.T) map[string]builtinManifestEntry {
	t.Helper()
	entries := map[string]builtinManifestEntry{}
	for _, contract := range loadNormalizedBuiltinManifest(t).Entries {
		entry := builtinManifestEntry{
			name: contract.Name, kind: contract.Kind,
			emueraEM: contract.Runtime.EmueraEM, emuera1824: contract.Runtime.Emuera1824,
			signature: contract.Signature, omission: contract.Omission, arguments: contract.ArgumentPolicy,
			result: contract.Result.Kind, effect: contract.Effect,
			resourceFamily: contract.ResourceFamily, transfer: contract.Transfer,
			stateResults: contract.StateResults, disposition: contract.Disposition,
		}
		if _, duplicate := entries[entry.name]; duplicate {
			t.Fatalf("duplicate builtin contract %s", entry.name)
		}
		entries[entry.name] = entry
	}
	return entries
}

func TestBuiltinContractManifestMatchesRegistry(t *testing.T) {
	manifest := loadBuiltinManifest(t)
	dispositions := map[string]int{}
	for _, spec := range contracts.BuiltinSpecs() {
		assertBuiltinManifestEntry(t, manifest, dispositions, spec.Name, spec)
	}
	for name := range manifest {
		t.Errorf("manifest builtin %s is not classified by the registry", name)
	}
	if dispositions["modeled"] != 562 ||
		dispositions["conservative"] != 9 || dispositions["conflict"] != 2 {
		t.Errorf("manifest dispositions = %v", dispositions)
	}
}

func TestSpriteGetColorStateResultManifestContract(t *testing.T) {
	entry, ok := loadBuiltinManifest(t)["SPRITEGETCOLOR"]
	if !ok {
		t.Fatal("SPRITEGETCOLOR is absent from the builtin manifest")
	}
	if entry.resourceFamily != "sprite" || entry.arguments != "eager-prefix" ||
		entry.result != "bounded" {
		t.Fatalf("SPRITEGETCOLOR manifest = %+v", entry)
	}
	contract := proofcontracts.VerifierContracts["SPRITEGETCOLOR"]
	want := proofcontracts.StateResults{
		Absent:   proofcontracts.StateResult{Kind: proofcontracts.StateResultInteger, Integer: -1},
		Profiles: proofcontracts.StateResultProfiles{EmueraEM: true, Emuera1824: true},
	}
	if got := manifestStateResults(t, entry.stateResults, entry.emueraEM != "-", entry.emuera1824 != "-"); got != want {
		t.Fatalf("SPRITEGETCOLOR manifest state results = %+v", got)
	}
	if contract.ResourceFamily != "sprite" || contract.StateResults != want {
		t.Fatalf("SPRITEGETCOLOR verifier contract = %+v", contract)
	}
}

func assertBuiltinManifestEntry(t *testing.T, manifest map[string]builtinManifestEntry, dispositions map[string]int, name string, spec contracts.BuiltinSpec) {
	t.Helper()
	entry, ok := manifest[name]
	if !ok {
		t.Errorf("registry builtin %s is absent from independent manifest", name)
		return
	}
	if got := manifestKind(entry.kind); got != spec.Kind {
		t.Errorf("%s kind=%v, manifest=%v", name, spec.Kind, got)
	}
	checkManifestAvailability(t, name, "emuera-em", entry.emueraEM, spec.EmueraEM, spec.CommandEmueraEM)
	checkManifestAvailability(t, name, "emuera-1824", entry.emuera1824, spec.Emuera1824, spec.CommandEmuera1824)
	if got := manifestDisposition(entry.disposition); got != spec.Support {
		t.Errorf("%s disposition=%v, manifest=%v", name, spec.Support, got)
	}
	if manifestMetadataMissing(entry) {
		t.Errorf("%s has incomplete manifest metadata: %+v", name, entry)
	}
	if entry.signature == "unavailable" && entry.disposition == "modeled" {
		t.Errorf("%s is modeled without independent signature evidence", name)
	}
	dispositions[entry.disposition]++
	checkManifestExecutionMetadata(t, entry, spec)
	delete(manifest, name)
}

func manifestMetadataMissing(entry builtinManifestEntry) bool {
	return entry.signature == "" || entry.omission == "" || entry.arguments == "" || entry.result == "" ||
		entry.effect == "" || entry.resourceFamily == "" || entry.transfer == ""
}

func loadNormalizedBuiltinManifest(t *testing.T) normalizedBuiltinManifest {
	t.Helper()
	path := filepath.Join("..", "..", "..", "contracts", "data", "builtin-contract-manifest.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var manifest normalizedBuiltinManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.SchemaVersion != 9 || len(manifest.Entries) != 573 {
		t.Fatalf("normalized manifest version=%d entries=%d",
			manifest.SchemaVersion, len(manifest.Entries))
	}
	return manifest
}

func TestNormalizedBuiltinManifestAndProofTable(t *testing.T) {
	manifest := loadNormalizedBuiltinManifest(t)
	seen := make(map[string]bool, len(manifest.Entries))
	for _, entry := range manifest.Entries {
		assertNormalizedBuiltinManifestEntry(t, seen, entry)
	}
	if len(proofcontracts.VerifierContracts) != len(seen) {
		t.Errorf("proof kernel table=%d manifest=%d",
			len(proofcontracts.VerifierContracts), len(seen))
	}
}

func assertNormalizedBuiltinManifestEntry(t *testing.T, seen map[string]bool, entry normalizedBuiltinManifestEntry) {
	t.Helper()
	if seen[entry.Name] {
		t.Errorf("duplicate normalized contract %s", entry.Name)
	}
	seen[entry.Name] = true
	if len(entry.Overloads) == 0 {
		t.Errorf("%s has incomplete normalized contract", entry.Name)
		return
	}
	assertManifestOverloads(t, entry)
	contract, ok := proofcontracts.VerifierContracts[entry.Name]
	if !ok {
		t.Errorf("%s is absent from verifier table", entry.Name)
		return
	}
	assertManifestProofContract(t, entry, contract)
}

func assertManifestOverloads(t *testing.T, entry normalizedBuiltinManifestEntry) {
	t.Helper()
	for _, overload := range entry.Overloads {
		if overload.Min < 0 || overload.Max >= 0 && overload.Max < overload.Min {
			t.Errorf("%s invalid overload %d..%d", entry.Name, overload.Min, overload.Max)
		}
		for _, argument := range overload.Arguments {
			if argument.Type == "" {
				t.Errorf("%s has an untyped argument", entry.Name)
			}
		}
	}
}

func assertManifestProofContract(t *testing.T, entry normalizedBuiltinManifestEntry, contract proofcontracts.Contract) {
	t.Helper()
	overload := entry.Overloads[0]
	if contract.MinArity != overload.Min || contract.MaxArity != overload.Max ||
		contract.Effect != entry.Effect || contract.ResourceFamily != entry.ResourceFamily ||
		contract.Transfer != entry.Transfer || contract.Disposition != entry.Disposition {
		t.Errorf("%s verifier contract drift: %+v", entry.Name, contract)
	}
	if contract.Result != manifestProofResult(entry.Result.Kind) || contract.Minimum != entry.Result.Min || contract.Maximum != entry.Result.Max || contract.ResultMinArity != entry.Result.MinArity || contract.ResultMaxArity != entry.Result.MaxArity {
		t.Errorf("%s verifier result drift: %+v", entry.Name, contract)
	}
	if want := manifestStateResults(t, entry.StateResults,
		entry.Runtime.EmueraEM != "-", entry.Runtime.Emuera1824 != "-"); contract.StateResults != want {
		t.Errorf("%s verifier state result drift: %+v, want %+v", entry.Name, contract.StateResults, want)
	}
	if entry.Disposition != "modeled" && (contract.Result == proofcontracts.ResultExact || contract.Result == proofcontracts.ResultBounded || contract.Transfer != "none") {
		t.Errorf("%s unsupported contract has execution semantics", entry.Name)
	}
}

func manifestStateResults(
	t *testing.T,
	results *normalizedBuiltinStateResults,
	emueraEM, emuera1824 bool,
) proofcontracts.StateResults {
	t.Helper()
	if results == nil {
		return proofcontracts.StateResults{}
	}
	return proofcontracts.StateResults{
		Absent:   manifestStateResult(t, results.Absent),
		Present:  manifestStateResult(t, results.Present),
		Profiles: proofcontracts.StateResultProfiles{EmueraEM: emueraEM, Emuera1824: emuera1824},
	}
}

func manifestStateResult(t *testing.T, result *normalizedBuiltinStateResult) proofcontracts.StateResult {
	t.Helper()
	if result == nil {
		return proofcontracts.StateResult{}
	}
	switch result.Kind {
	case "integer":
		if result.Integer == nil {
			t.Errorf("state result integer is missing its value")
			return proofcontracts.StateResult{}
		}
		return proofcontracts.StateResult{Kind: proofcontracts.StateResultInteger, Integer: *result.Integer}
	case "string":
		if result.String == nil {
			t.Errorf("state result string is missing its value")
			return proofcontracts.StateResult{}
		}
		return proofcontracts.StateResult{Kind: proofcontracts.StateResultString, String: *result.String}
	default:
		t.Errorf("unknown state result kind %q", result.Kind)
		return proofcontracts.StateResult{}
	}
}

func manifestProofResult(value string) proofcontracts.ResultKind {
	switch value {
	case "exact":
		return proofcontracts.ResultExact
	case "bounded":
		return proofcontracts.ResultBounded
	case "void":
		return proofcontracts.ResultVoid
	default:
		return proofcontracts.ResultUnknown
	}
}

func checkManifestExecutionMetadata(
	t *testing.T,
	entry builtinManifestEntry,
	spec contracts.BuiltinSpec,
) {
	t.Helper()
	name := entry.name
	if entry.result == "exact" && spec.ResultModel&contracts.BuiltinResultExact == 0 {
		t.Errorf("%s lost independently recorded exact result", name)
	}
	if entry.result == "bounded" && spec.ResultModel&contracts.BuiltinResultBounded == 0 {
		t.Errorf("%s lost independently recorded bounded result", name)
	}
	checkManifestArgumentPolicy(t, entry, spec)
	checkManifestResourceOperation(t, entry, spec)
	checkManifestHandlerMetadata(t, name, spec)
}

func checkManifestArgumentPolicy(t *testing.T, entry builtinManifestEntry, spec contracts.BuiltinSpec) {
	t.Helper()
	name := entry.name
	switch entry.arguments {
	case "debug-only":
		if spec.CommandArguments != contracts.BuiltinArgumentsDebugOnly {
			t.Errorf("%s debug policy=%v", name, spec.CommandArguments)
		}
	case "raw":
		if spec.Kind&contracts.BuiltinCommand != 0 && spec.CommandArguments != contracts.BuiltinArgumentsRaw {
			t.Errorf("%s raw policy=%v", name, spec.CommandArguments)
		}
	case "eager":
		if spec.Kind&contracts.BuiltinMethod != 0 && spec.HasEagerPrefix {
			t.Errorf("%s has unexpected prefix filtering", name)
		}
	case "eager-prefix":
		if spec.Kind&contracts.BuiltinMethod != 0 && (!spec.HasEagerPrefix || spec.ArgumentPolicy != contracts.BuiltinArgumentsEagerPrefix) {
			t.Errorf("%s lost eager-prefix evaluation", name)
		}
	}
}

func checkManifestResourceOperation(t *testing.T, entry builtinManifestEntry, spec contracts.BuiltinSpec) {
	t.Helper()
	name := entry.name
	expectedFamily, knownFamily := map[string]contracts.BuiltinResourceFamily{
		"none": contracts.BuiltinResourceNone, "map": contracts.BuiltinResourceMap, "xml": contracts.BuiltinResourceXML,
		"datatable": contracts.BuiltinResourceDataTable, "graphics": contracts.BuiltinResourceGraphics,
		"sprite": contracts.BuiltinResourceSprite,
	}[entry.resourceFamily]
	if !knownFamily {
		t.Errorf("%s has unknown resource family %q", name, entry.resourceFamily)
		return
	}
	if spec.ResourceFamily != expectedFamily {
		t.Errorf("%s resource family=%v, manifest=%v", name, spec.ResourceFamily, expectedFamily)
	}
	expectedOperation := map[string]contracts.BuiltinResourceOperation{
		"resource-create":     contracts.BuiltinResourceCreate,
		"resource-exist":      contracts.BuiltinResourceExist,
		"resource-release":    contracts.BuiltinResourceRelease,
		"resource-map-get":    contracts.BuiltinResourceMapGet,
		"resource-map-has":    contracts.BuiltinResourceMapHas,
		"resource-map-set":    contracts.BuiltinResourceMapSet,
		"resource-map-remove": contracts.BuiltinResourceMapRemove,
		"resource-map-size":   contracts.BuiltinResourceMapSize,
		"resource-map-clear":  contracts.BuiltinResourceMapClear,
	}[entry.transfer]
	if expectedOperation != contracts.BuiltinResourceOperationNone &&
		spec.ResourceOperation != expectedOperation {
		t.Errorf("%s resource operation=%v, manifest=%v",
			name, spec.ResourceOperation, expectedOperation)
	}
}

func checkManifestHandlerMetadata(t *testing.T, name string, spec contracts.BuiltinSpec) {
	t.Helper()
	if spec.MethodSupport == contracts.BuiltinModeled {
		if spec.ContractFamily == contracts.BuiltinContractNone || abstractEvaluatorHandler(spec.Evaluator) == nil {
			t.Errorf("%s modeled method has no unique execution handler", name)
		}
	} else if spec.ContractFamily != contracts.BuiltinContractNone || spec.Evaluator != contracts.BuiltinEvaluatorNone {
		t.Errorf("%s unsupported method has an execution handler", name)
	}
	if spec.CommandSupport == contracts.BuiltinModeled {
		if spec.CommandContract == contracts.BuiltinContractNone {
			t.Errorf("%s modeled command has no contract handler", name)
		}
	} else if spec.CommandContract != contracts.BuiltinContractNone {
		t.Errorf("%s unsupported command has an execution handler", name)
	}
}

func checkManifestAvailability(
	t *testing.T,
	name, runtime, value string,
	method, command bool,
) {
	t.Helper()
	if gotMethod, gotCommand := manifestAvailability(value); gotMethod != method || gotCommand != command {
		t.Errorf("%s %s availability=%s, registry method=%t command=%t",
			name, runtime, value, method, command)
	}
}

func manifestKind(value string) contracts.BuiltinKind {
	switch value {
	case "method":
		return contracts.BuiltinMethod
	case "command":
		return contracts.BuiltinCommand
	case "method+command":
		return contracts.BuiltinMethod | contracts.BuiltinCommand
	default:
		return 0
	}
}

func manifestAvailability(value string) (method, command bool) {
	for _, part := range strings.Split(value, "+") {
		switch part {
		case "method":
			method = true
		case "command":
			command = true
		}
	}
	return
}

func manifestDisposition(value string) contracts.BuiltinSupport {
	switch value {
	case "modeled":
		return contracts.BuiltinModeled
	case "conflict":
		return contracts.BuiltinConflict
	default:
		return contracts.BuiltinConservative
	}
}

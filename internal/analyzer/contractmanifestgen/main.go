package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"os"
	"path/filepath"
)

func main() {
	checkOnly := flag.Bool("check", false, "fail when generated contracts are stale")
	rootPath := flag.String("root", filepath.Join("..", ".."), "repository root for manifests and generated files")
	flag.Parse()
	root := filepath.Clean(*rootPath)
	contracts := readBuiltinManifest(filepath.Join(root, builtinManifestPath))
	variables := readVariableManifest(filepath.Join(root, variableManifestPath))
	outputs := generatedOutputs(root, contracts, variables)
	for path, data := range outputs {
		if *checkOnly {
			current, err := os.ReadFile(path)
			check(err)
			if !bytes.Equal(current, data) {
				panic("stale generated contract: " + path)
			}
			continue
		}
		check(os.WriteFile(path, data, 0o644))
	}
}

func generatedOutputs(root string, contracts []normalizedContract, variables []normalizedVariableContract) map[string][]byte {
	execution := executionBytes(contracts)
	return map[string][]byte{
		filepath.Join(root, "internal/contracts/builtin_metadata_gen.go"):              analyzerContractBytes(contracts),
		filepath.Join(root, "internal/contracts/execution_gen.go"):                     execution,
		filepath.Join(root, "internal/proofkernel/contracts/execution_gen.go"):         execution,
		filepath.Join(root, builtinManifestPath):                                       normalizedManifestBytes(contracts),
		filepath.Join(root, "internal/contracts/input_commands_gen.go"):                inputCommandsBytes(contracts),
		filepath.Join(root, "internal/contracts/summary_policy_gen.go"):                summaryPoliciesBytes(contracts),
		filepath.Join(root, variableManifestPath):                                      variableManifestBytes(variables),
		filepath.Join(root, "internal/contracts/system_variables_gen.go"):              flowVariableContractsBytes(variables),
		filepath.Join(root, "internal/proofkernel/contracts/contracts_gen.go"):         kernelContractsBytes(contracts),
		filepath.Join(root, "internal/proofkernel/contracts/contracts_by_kind_gen.go"): kernelContractsByKindBytes(contracts),
		filepath.Join(root, "internal/proofkernel/contracts/contracts_method_gen.go"):  kernelContractVariantsBytes(contracts, "method"),
		filepath.Join(root, "internal/proofkernel/contracts/method_return_gen.go"):     kernelMethodReturnTypesBytes(contracts),
		filepath.Join(root, "internal/proofkernel/contracts/contracts_command_gen.go"): kernelContractVariantsBytes(contracts, "command"),
		filepath.Join(root, "internal/proofkernel/contracts/summary_policy_gen.go"):    kernelSummaryPoliciesBytes(contracts),
		filepath.Join(root, "internal/proofkernel/contracts/system_variables_gen.go"):  kernelVariableContractsBytes(variables),
	}
}

const builtinManifestPath = "internal/contracts/data/builtin-contract-manifest.json"
const variableManifestPath = "internal/contracts/data/system-variable-contract-manifest.json"

func readBuiltinManifest(path string) []normalizedContract {
	var manifest normalizedManifest
	decodeStrictJSON(path, &manifest)
	if manifest.SchemaVersion != 9 || len(manifest.Entries) == 0 {
		panic("unsupported or empty builtin contract manifest")
	}
	seen := make(map[string]struct{}, len(manifest.Entries))
	previous := ""
	for _, contract := range manifest.Entries {
		if contract.Name == "" || contract.Signature == "" ||
			(contract.Omission != "yes" && contract.Omission != "no" && contract.Omission != "unknown") {
			panic("invalid builtin contract manifest entry: " + contract.Name)
		}
		if _, exists := seen[contract.Name]; exists {
			panic("duplicate builtin contract manifest entry: " + contract.Name)
		}
		if contract.Name <= previous {
			panic("unsorted builtin contract manifest entry: " + contract.Name)
		}
		previous = contract.Name
		if !validContractKind(contract.Kind) || contract.ArgumentPolicy == "" || contract.Result.Kind == "" ||
			contract.Effect == "" || contract.ResourceFamily == "" || contract.Transfer == "" {
			panic("incomplete builtin contract manifest entry: " + contract.Name)
		}
		for i, variant := range contract.ResultVariants {
			if contract.Result.Kind != "bounded" || variant.Kind != "bounded" || variant.Min > variant.Max || variant.Min < contract.Result.Min || variant.Max > contract.Result.Max || variant.MinArity < 0 || variant.MaxArity >= 0 && variant.MaxArity < variant.MinArity {
				panic("invalid builtin result variant: " + contract.Name)
			}
			for _, previous := range contract.ResultVariants[:i] {
				if (previous.MaxArity < 0 || variant.MinArity <= previous.MaxArity) && (variant.MaxArity < 0 || previous.MinArity <= variant.MaxArity) {
					panic("overlapping builtin result variants: " + contract.Name)
				}
			}
		}
		validateExecution(contract)
		seen[contract.Name] = struct{}{}
		if contract.Disposition != "modeled" && contract.Disposition != "conservative" && contract.Disposition != "conflict" {
			panic("invalid builtin contract disposition: " + contract.Name)
		}
		for _, overload := range contract.Overloads {
			if !validContractKind(overload.Kind) || overload.Min < 0 || overload.Max >= 0 && overload.Max < overload.Min {
				panic("invalid builtin overload arity: " + contract.Name)
			}
			if runtime := overload.Runtime; runtime != nil {
				if !validOverloadRuntime(runtime.EmueraEM, contract.Runtime.EmueraEM, overload.Kind) ||
					!validOverloadRuntime(runtime.Emuera1824, contract.Runtime.Emuera1824, overload.Kind) ||
					runtime.EmueraEM == "-" && runtime.Emuera1824 == "-" {
					panic("invalid builtin overload runtime: " + contract.Name)
				}
			}
			for _, argument := range overload.Arguments {
				if argument.Type == "" {
					panic("missing builtin argument type: " + contract.Name)
				}
				if argument.Type == "unknown" && contract.Disposition == "modeled" {
					panic("unparsed modeled builtin argument: " + contract.Name)
				}
			}
		}
	}
	return manifest.Entries
}

func validOverloadRuntime(availability, registration, kind string) bool {
	return availability == "-" || availability == kind && runtimeSupportsKind(registration, kind)
}

func validContractKind(kind string) bool {
	switch kind {
	case "method", "command", "method+command":
		return true
	default:
		return false
	}
}

func readVariableManifest(path string) []normalizedVariableContract {
	var manifest variableManifest
	decodeStrictJSON(path, &manifest)
	if manifest.SchemaVersion != 2 || len(manifest.Entries) == 0 {
		panic("unsupported or empty system variable contract manifest")
	}
	seen := make(map[string]struct{}, len(manifest.Entries))
	for _, item := range manifest.Entries {
		if item.Name == "" || item.Rank < 0 || item.Rank > 3 ||
			(item.Value != "integer" && item.Value != "string") ||
			(item.Storage != "character" && item.Storage != "local" && item.Storage != "engine" && item.Storage != "global") ||
			(item.Disposition != "modeled" && item.Disposition != "conflict") ||
			(item.Runtime.EmueraEM != "available" && item.Runtime.EmueraEM != "-") ||
			(item.Runtime.Emuera1824 != "available" && item.Runtime.Emuera1824 != "-") {
			panic("invalid system variable contract manifest entry: " + item.Name)
		}
		if _, exists := seen[item.Name]; exists {
			panic("duplicate system variable contract manifest entry: " + item.Name)
		}
		seen[item.Name] = struct{}{}
	}
	return manifest.Entries
}

func decodeStrictJSON(path string, value any) {
	data, err := os.ReadFile(path)
	check(err)
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	check(decoder.Decode(value))
	var extra any
	if err := decoder.Decode(&extra); err == nil {
		panic("trailing JSON value in " + path)
	} else if err != io.EOF {
		check(err)
	}
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

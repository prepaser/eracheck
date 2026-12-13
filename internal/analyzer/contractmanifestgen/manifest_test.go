package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCheckedInManifestsGenerateArtifacts(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", ".."))
	contracts := readBuiltinManifest(filepath.Join(root, builtinManifestPath))
	variables := readVariableManifest(filepath.Join(root, variableManifestPath))
	byName := make(map[string]normalizedContract, len(contracts))
	for _, contract := range contracts {
		byName[contract.Name] = contract
	}
	if abs := byName["ABS"]; abs.Signature != "int ABS(int)" || abs.Omission != "no" || abs.Disposition != "modeled" {
		t.Fatalf("ABS manifest contract = %#v", abs)
	}
	if join := byName["STRJOIN"]; join.Signature != "string STRJOIN(stringArray(, separator, startIndex, joinCount))" || join.Omission != "yes" {
		t.Fatalf("STRJOIN manifest contract = %#v", join)
	}
	outputs := generatedOutputs(root, contracts, variables)
	for path, want := range outputs {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("generated artifact is stale: %s", path)
		}
	}
}

func TestManifestReaderRejectsUnknownFieldsAndDuplicateEntries(t *testing.T) {
	entry := `{"name":"ABS","kind":"method","operation":"Builtin","signature":"ABS()","omission":"no","argumentPolicy":"eager","result":{"kind":"unknown"},"effect":"pure-or-read","resourceFamily":"none","transfer":"none","disposition":"modeled"}`
	valid := `{"schemaVersion":9,"entries":[` + entry + `]}`
	path := filepath.Join(t.TempDir(), "manifest.json")
	if err := os.WriteFile(path, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readBuiltinManifest(path); len(got) != 1 {
		t.Fatalf("valid manifest = %#v", got)
	}
	for _, test := range []struct{ name, data, reason string }{
		{"input-non-input", strings.Replace(valid, `"operation":`, `"inputKind":"Number","operation":`, 1), "input kind on non-input"},
		{"unknown-input", strings.Replace(valid, `"operation":`, `"inputKind":"Other","operation":`, 1), "unknown input kind"},
		{"wrong-call-kind", strings.Replace(valid, `"operation":"Builtin"`, `"operation":"Call","numeric":"Actuals"`, 1), "call kind conflicts with operation"},
		{"invalid-raw-form", strings.Replace(valid, `"operation":`, `"rawForm":true,"operation":`, 1), "raw form missing raw text"},
		{"unknown-numeric", strings.Replace(valid, `"operation":`, `"numeric":"Other","operation":`, 1), "unknown numeric schedule"},
		{"conflicting-numeric", strings.Replace(valid, `"operation":`, `"numeric":"Expression","operation":`, 1), "numeric schedule conflicts with operation"},
		{"unknown-call-kind", strings.Replace(valid, `"operation":`, `"callKind":"Other","operation":`, 1), "unknown call kind"},
		{"flags-without-call", strings.Replace(valid, `"operation":`, `"optionalCall":true,"operation":`, 1), "call flags on non-call"},
		{"method-call", strings.Replace(valid, `"operation":`, `"callKind":"Static","operation":`, 1), "command call on method"},
		{"bad-condition", strings.Replace(valid, `"operation":`, `"condition":true,"operation":`, 1), "invalid condition operation"},
		{"bad-partial", strings.Replace(valid, `"operation":`, `"partial":true,"operation":`, 1), "command flags on method"},
		{"missing-operation", strings.Replace(valid, `"operation":"Builtin",`, "", 1), "unknown execution operation"},
		{"unknown-operation", strings.Replace(valid, "Builtin", "Broken", 1), "unknown execution operation"},
		{"conflicting-disposition", strings.Replace(valid, "Builtin", "Conservative", 1), "inconsistent execution disposition"},
		{"duplicate-slot", strings.Replace(valid, `"operation":`, `"methodOrder":[0,0],"operation":`, 1), "invalid method argument order"},
		{"wrong-arity", strings.Replace(valid, `"operation":`, `"methodOrder":[0,1],"operation":`, 1), "method order disagrees with arity"},
		{"invalid-flag", strings.Replace(valid, `"operation":`, `"wait":true,"operation":`, 1), "non-output display flags"},
		{"unknown-field", strings.Replace(valid, `"schemaVersion":9`, `"schemaVersion":9,"unexpected":true`, 1), "unknown field"},
		{"duplicate", `{"schemaVersion":9,"entries":[` + entry + `,` + entry + `]}`, "duplicate builtin contract"},
		{"trailing", valid + ` {}`, "trailing JSON value"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "manifest.json")
			if err := os.WriteFile(path, []byte(test.data), 0o600); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if recovered := recover(); recovered == nil || !strings.Contains(fmt.Sprint(recovered), test.reason) {
					t.Fatalf("invalid manifest panic = %v, want %q", recovered, test.reason)
				}
			}()
			readBuiltinManifest(path)
		})
	}
}

func TestResourceContractsAreConsistentInStoredManifest(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", ".."))
	for _, contract := range readBuiltinManifest(filepath.Join(root, builtinManifestPath)) {
		if strings.HasPrefix(contract.Transfer, "resource-") && contract.ResourceFamily == "none" {
			t.Errorf("%s transfer=%q resource family=%q", contract.Name, contract.Transfer, contract.ResourceFamily)
		}
	}

}

func TestMethodReturnTypesFromSignatures(t *testing.T) {
	entries := []normalizedContract{
		{Name: "NUMBER", Kind: "method", Signature: "int NUMBER(value)"},
		{Name: "TEXT", Kind: "method", Signature: "1. string TEXT value"},
		{Name: "MIXED", Kind: "method", Signature: "int MIXED() / string MIXED()"},
		{Name: "UNKNOWN", Kind: "method", Signature: "UNKNOWN(value)"},
		{Name: "COMMAND", Kind: "command", Signature: "int COMMAND(value)"},
	}
	generated := string(kernelMethodReturnTypesBytes(entries))
	if !strings.Contains(generated, `"NUMBER": StateResultInteger`) || !strings.Contains(generated, `"TEXT":`) || !strings.Contains(generated, `StateResultString`) {
		t.Fatalf("missing explicit return types: %s", generated)
	}
	for _, name := range []string{"MIXED", "UNKNOWN", "COMMAND"} {
		if strings.Contains(generated, `"`+name+`"`) {
			t.Errorf("%s got an inferred return type", name)
		}
	}
}

package contracts

import "testing"

func TestGeneratedSystemVariableInventory(t *testing.T) {
	specs := SystemVariableSpecs()
	if len(specs) != 158 {
		t.Fatalf("got %d system variables, want 158", len(specs))
	}
	for _, test := range []struct {
		name    string
		storage VariableStorage
		rank    uint8
	}{
		{"FLAG", VariableGlobal, 1},
		{"CFLAG", VariableCharacter, 1},
		{"CDFLAG", VariableCharacter, 2},
		{"LOCAL", VariableLocal, 1},
		{"CHARANUM", VariableEngine, 0},
	} {
		spec, ok := SystemVariable(test.name)
		if !ok || spec.Storage != test.storage || spec.Rank != test.rank {
			t.Errorf("%s = %#v, modeled=%t", test.name, spec, ok)
		}
	}
	if _, ok := SystemVariable("GAMEBASE_URL"); ok {
		t.Fatal("runtime-only variable was modeled as a common contract")
	}
	for _, name := range []string{"CVAR", "CVAR2D", "CVARS", "CVARS2D", "REF", "REF2D", "REF3D", "REFS", "REFS2D", "REFS3D", "VAR", "VAR2D", "VAR3D", "VARS", "VARS2D", "VARS3D"} {
		if _, ok := SystemVariable(name); ok {
			t.Errorf("storage kind %s was registered as a system variable", name)
		}
	}
}

func TestSystemVariableDeclarationFacts(t *testing.T) {
	declaration, storage, ok := SystemVariableDeclaration("CDFLAG")
	if !ok || storage != VariableCharacter || !declaration.Character || declaration.String || declaration.Constant || len(declaration.Dimensions) != 2 {
		t.Fatalf("CDFLAG declaration = %#v, storage = %d, known = %t", declaration, storage, ok)
	}
	declaration, storage, ok = SystemVariableDeclaration("FLAG")
	if !ok || storage != VariableGlobal || declaration.Character || declaration.String || len(declaration.Dimensions) != 1 {
		t.Fatalf("FLAG declaration = %#v, storage = %d, known = %t", declaration, storage, ok)
	}
	declaration, storage, ok = SystemVariableDeclaration("ITEMNAME")
	if !ok || storage != VariableEngine || !declaration.Constant || !declaration.String || len(declaration.Dimensions) != 1 {
		t.Fatalf("ITEMNAME declaration = %#v, storage = %d, known = %t", declaration, storage, ok)
	}
	declaration, storage, ok = SystemVariableDeclaration("GAMEBASE_TITLE")
	if !ok || storage != VariableEngine || !declaration.Constant || !declaration.String || len(declaration.Dimensions) != 0 {
		t.Fatalf("GAMEBASE_TITLE declaration = %#v, storage = %d, known = %t", declaration, storage, ok)
	}
	if _, _, ok := SystemVariableDeclaration("GAMEBASE_URL"); ok {
		t.Fatal("unmodeled system variable returned declaration facts")
	}
}

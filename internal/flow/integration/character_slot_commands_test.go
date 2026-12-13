package integration

import (
	"path/filepath"
	"slices"
	"testing"
)

func TestExactCharacterCountChecksAdditionalCharacterSlots(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(`@MAIN
DELALLCHARA
PICKUPCHARA MASTER,TARGET,ASSI
DELALLCHARA
PICKUPCHARA 0
DELALLCHARA
RESET_STAIN 0
DELALLCHARA
PRINT_ABL 0
DELALLCHARA
PRINT_TALENT 0
DELALLCHARA
PRINT_MARK 0
DELALLCHARA
PRINT_EXP 0
DELALLCHARA
PRINT_PALAM 0
DELALLCHARA
SAVECHARA "save","description",0
`), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA156" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{5, 7, 9, 11, 13, 15, 17, 19}; !slices.Equal(lines, want) {
		t.Fatalf("ERA156 lines = %v, diagnostics = %#v", lines, result.Diagnostics)
	}
}

func TestExactCharacterCountDoesNotDuplicateStaticSlotContracts(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(`@MAIN
DELALLCHARA
PICKUPCHARA -1
RESET_STAIN -1
SAVECHARA "save","description",-1
DELCHARA -1
`), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA156" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{3, 4, 5, 6}; !slices.Equal(lines, want) || result.Errors != len(want) {
		t.Fatalf("ERA156 lines = %v, diagnostics = %#v", lines, result.Diagnostics)
	}
}

func TestExactCharacterCountReportsFlowDerivedInvalidSlot(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(`@MAIN
#DIM SLOT
DELALLCHARA
SLOT = -1
PRINT_ABL SLOT
`), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Diagnostics) != 1 || result.Diagnostics[0].Code != "ERA156" || result.Diagnostics[0].Line != 5 {
		t.Fatalf("diagnostics = %#v", result.Diagnostics)
	}
}

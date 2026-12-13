package integration

import (
	"fmt"
	"testing"
)

func TestCharacterSelectorEquivalentSpellings(t *testing.T) {
	for _, write := range []string{"CFLAG:0", "CFLAG:TARGET:0", "CFLAG:0:0"} {
		for _, read := range []string{"CFLAG:0", "CFLAG:TARGET:0", "CFLAG:0:0"} {
			t.Run(write+"/"+read, func(t *testing.T) {
				source := fmt.Sprintf("@MAIN\nDELALLCHARA\nADDVOIDCHARA\nTARGET = 0\n%s = 1\nPRINTFORMW {ABS(1)}\nIF %s != 1\nPRINTL dead\nENDIF\n", write, read)
				result, audit := analyzeAllAudits(t, source)
				if !era200Lines(result)[7] {
					t.Fatalf("equivalent storage not certified: %+v; lineage=%+v", result.Diagnostics, audit.LineageSuppressions)
				}
			})
		}
	}
}

func TestCharacterSelectorEquivalentNumericFamilies(t *testing.T) {
	for _, variable := range []string{"TALENT", "BASE"} {
		for _, reversed := range []bool{false, true} {
			write, read := variable+":0", variable+":TARGET:0"
			if reversed {
				write, read = read, write
			}
			source := fmt.Sprintf("@MAIN\nDELALLCHARA\nADDVOIDCHARA\nTARGET = 0\n%s = 1\nPRINTFORMW {ABS(1)}\nIF %s != 1\nPRINTL dead\nENDIF\n", write, read)
			result, audit := analyzeAllAudits(t, source)
			if !era200Lines(result)[7] {
				t.Fatalf("%s -> %s: %+v; lineage=%+v", write, read, result.Diagnostics, audit.LineageSuppressions)
			}
		}
	}
}

func TestCharacterSelectorEquivalenceBoundaries(t *testing.T) {
	for _, change := range []string{
		"TARGET = 1",
		"TARGET = ARG",
		"CFLAG:TARGET:0 = ARG",
		"CALLFORM UNKNOWN_{ARG}",
		"DELALLCHARA\nADDVOIDCHARA\nADDVOIDCHARA\nCFLAG:0 = ARG",
	} {
		t.Run(change, func(t *testing.T) {
			source := "@MAIN\nDELALLCHARA\nADDVOIDCHARA\nADDVOIDCHARA\nTARGET = 0\nCFLAG:0 = 1\n" + change + "\nPRINTFORMW {ABS(1)}\nIF CFLAG:TARGET:0 != 1\nPRINTL live\nENDIF\n"
			result, _ := analyzeAllAudits(t, source)
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA200" {
					t.Fatalf("uncertified selector/storage change produced condition warning: %+v", result.Diagnostics)
				}
			}
		})
	}
}

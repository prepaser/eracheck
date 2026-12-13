package lineage

import (
	"fmt"
	"strings"
	"testing"
)

func TestEvaluatedSourceConcreteWriteOracle(t *testing.T) {
	accepted := 0
	for depth := 0; depth < 5; depth++ {
		for _, mutates := range []bool{false, true} {
			for _, raw := range []bool{false, true} {
				value, after := 2, 2
				expression := "1"
				if mutates {
					expression = `SETVAR("VALUE", 3)`
					if !raw {
						after = 3
					}
				}
				expression = strings.Repeat("ABS(", depth) + expression + strings.Repeat(")", depth)
				source := "PRINTFORM {" + expression + "}"
				if raw {
					source = "PRINTL {" + expression + "}"
				}
				if VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: source, Fact: "VALUE"}).Certified {
					accepted++
					if after != value {
						t.Fatalf("preservation contradicts concrete write: %s", source)
					}
				}
			}
		}
	}
	if accepted == 0 {
		t.Fatal("oracle exercised no certified path")
	}
}

func TestCharacterIdentityConcreteOracle(t *testing.T) {
	accepted := 0
	for target := 0; target < 2; target++ {
		for element := 0; element < 2; element++ {
			for action := 0; action < 4; action++ {
				var characters [2][2]int
				characters[target][element] = 7
				nodes := []Node{{Source: fmt.Sprintf("CFLAG:%d = 7", element)}}
				current := target
				switch action {
				case 0:
					nodes = append(nodes, Node{Source: "; unchanged"})
				case 1:
					current = 1 - target
					nodes = append(nodes, Node{Source: fmt.Sprintf("TARGET = %d", current)})
				case 2:
					characters[target][element] = 3
					nodes = append(nodes, Node{Source: "ALIAS = 3"})
				case 3:
					characters[0], characters[1] = characters[1], characters[0]
					nodes = append(nodes, Node{Source: "SWAPCHARA 0, 1"})
				}
				nodes = append(nodes, Node{Source: fmt.Sprintf("IF CFLAG:%d != 7", element)})
				witness := CharacterIdentityWitness{CFG: CFGCertificate{Nodes: nodes}, OriginNode: 0, UseNode: len(nodes) - 1,
					Fact: fmt.Sprintf("$ARRAY:CFLAG:%d", element)}
				if VerifyCharacterIdentity(witness) {
					accepted++
					if characters[current][element] != 7 {
						t.Fatalf("identity contradicts concrete state: target=%d element=%d action=%d", target, element, action)
					}
				}
			}
		}
	}
	if accepted == 0 {
		t.Fatal("oracle exercised no certified path")
	}
}

func TestCharacterPreservationConcreteOracle(t *testing.T) {
	accepted := 0
	for target := 0; target < 2; target++ {
		for slot := 0; slot < 2; slot++ {
			for element := 0; element < 2; element++ {
				for _, explicit := range []bool{false, true} {
					for action := 0; action < 5; action++ {
						values := [2][2]int{{11, 12}, {21, 22}}
						selector := target
						fact := fmt.Sprintf("$ARRAY:CFLAG:%d", element)
						if explicit {
							selector = slot
							fact = fmt.Sprintf("$ARRAY:CFLAG:%d:%d", slot, element)
						}
						before := values[selector][element]
						source := "PRINTL raw text"
						switch action {
						case 1:
							targetAfter := 1 - target
							source = fmt.Sprintf("TARGET = %d", targetAfter)
							if !explicit {
								selector = targetAfter
							}
						case 2:
							source = fmt.Sprintf("CFLAG:%d:%d = 99", slot, element)
							values[slot][element] = 99
						case 3:
							source = "SWAPCHARA 0, 1"
							values[0], values[1] = values[1], values[0]
						case 4:
							source = "ALIAS = 99"
							values[selector][element] = 99
						}
						w := RuntimeStatementPreservationWitness{Source: source, Fact: fact,
							Declarations: []MutationDeclaration{{Name: "ALIAS", Source: "#DIM REF ALIAS"}}}
						if VerifyCharacterObservation(w) {
							accepted++
							if values[selector][element] != before {
								t.Fatalf("unsound preservation: %s, %s", fact, source)
							}
						}
					}
				}
			}
		}
	}
	if accepted == 0 {
		t.Fatal("oracle exercised no certified path")
	}
}

package model

import "strings"

func IsCharacterVariable(name string) bool {
	switch strings.ToUpper(name) {
	case "ABL", "BASE", "CDFLAG", "CDOWN", "CFLAG", "CSTR", "CUP", "CVAR", "CVAR2D", "CVARS", "CVARS2D", "DOWNBASE", "EQUIP", "EX", "EXP", "GOTJUEL", "JUEL", "MARK", "MAXBASE", "NOWEX", "PALAM", "RELATION", "SOURCE", "STAIN", "TALENT", "TCVAR", "TEQUIP":
		return true
	default:
		return false
	}
}

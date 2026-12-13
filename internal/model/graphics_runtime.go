package model

import "strings"

// LegacyWinAPIGraphicsGuard reports methods whose argument evaluation is
// unsafe to assume for a loaded legacy or divergent drawing configuration.
func LegacyWinAPIGraphicsGuard(settings RuntimeSettings, name string) bool {
	if !settings.Loaded || !LegacyWinAPIGraphicsGuardName(name) {
		return false
	}
	mode := strings.ToUpper(strings.TrimSpace(settings.TextDrawingMode))
	return mode == "WINAPI" || mode == ""
}

func LegacyWinAPIGraphicsGuardName(name string) bool {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "GCREATED", "GWIDTH", "GHEIGHT", "GGETCOLOR", "GSETCOLOR", "GSETBRUSH", "GSETFONT", "GSETPEN",
		"GCREATE", "GCREATEFROMFILE", "GDISPOSE", "SPRITECREATE", "GCLEAR", "GFILLRECTANGLE", "GDRAWG",
		"GDRAWGWITHMASK", "GDRAWSPRITE", "SPRITEANIMECREATE", "SPRITEANIMEADDFRAME", "CBGSETG", "CBGSETBMAPG",
		"CBGSETBUTTONSPRITE", "GSAVE", "GLOAD":
		return true
	default:
		return false
	}
}

package contracts

import (
	"sort"
	"strings"
)

var knownColorNames = func() map[string]struct{} {
	names := strings.Fields(`
ActiveBorder ActiveCaption ActiveCaptionText AppWorkspace Control ControlDark ControlDarkDark ControlLight
ControlLightLight ControlText Desktop GrayText Highlight HighlightText HotTrack InactiveBorder InactiveCaption
InactiveCaptionText Info InfoText Menu MenuText ScrollBar Window WindowFrame WindowText AliceBlue AntiqueWhite
Aqua Aquamarine Azure Beige Bisque Black BlanchedAlmond Blue BlueViolet Brown BurlyWood CadetBlue Chartreuse
Chocolate Coral CornflowerBlue Cornsilk Crimson Cyan DarkBlue DarkCyan DarkGoldenrod DarkGray DarkGreen
DarkKhaki DarkMagenta DarkOliveGreen DarkOrange DarkOrchid DarkRed DarkSalmon DarkSeaGreen DarkSlateBlue
DarkSlateGray DarkTurquoise DarkViolet DeepPink DeepSkyBlue DimGray DodgerBlue Firebrick FloralWhite ForestGreen
Fuchsia Gainsboro GhostWhite Gold Goldenrod Gray Green GreenYellow Honeydew HotPink IndianRed Indigo Ivory Khaki
Lavender LavenderBlush LawnGreen LemonChiffon LightBlue LightCoral LightCyan LightGoldenrodYellow LightGray
LightGreen LightPink LightSalmon LightSeaGreen LightSkyBlue LightSlateGray LightSteelBlue LightYellow Lime
LimeGreen Linen Magenta Maroon MediumAquamarine MediumBlue MediumOrchid MediumPurple MediumSeaGreen
MediumSlateBlue MediumSpringGreen MediumTurquoise MediumVioletRed MidnightBlue MintCream MistyRose Moccasin
NavajoWhite Navy OldLace Olive OliveDrab Orange OrangeRed Orchid PaleGoldenrod PaleGreen PaleTurquoise
PaleVioletRed PapayaWhip PeachPuff Peru Pink Plum PowderBlue Purple Red RosyBrown RoyalBlue SaddleBrown Salmon
SandyBrown SeaGreen SeaShell Sienna Silver SkyBlue SlateBlue SlateGray Snow SpringGreen SteelBlue Tan Teal
Thistle Tomato Turquoise Violet Wheat White WhiteSmoke Yellow YellowGreen ButtonFace ButtonHighlight ButtonShadow
GradientActiveCaption GradientInactiveCaption MenuBar MenuHighlight RebeccaPurple
`)
	out := make(map[string]struct{}, len(names))
	for _, name := range names {
		out[strings.ToUpper(name)] = struct{}{}
	}
	return out
}()

func KnownColor(name string) bool {
	_, ok := knownColorNames[strings.ToUpper(strings.TrimSpace(name))]
	return ok
}

func LegacyKnownColor(name string) bool {
	return KnownColor(name) && !strings.EqualFold(strings.TrimSpace(name), "RebeccaPurple")
}

func KnownColorCount() int { return len(knownColorNames) }

func KnownColors() []string {
	out := make([]string, 0, len(knownColorNames))
	for name := range knownColorNames {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

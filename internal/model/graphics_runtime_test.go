package model

import "testing"

func TestLegacyWinAPIGraphicsGuardModes(t *testing.T) {
	for _, test := range []struct {
		name, mode, method string
		loaded, want       bool
	}{
		{name: "legacy WINAPI", mode: "WINAPI", method: "GCREATED", loaded: true, want: true},
		{name: "common unknown", mode: "", method: "GCREATED", loaded: true, want: true},
		{name: "text renderer", mode: "TEXTRENDERER", method: "GCREATED", loaded: true},
		{name: "graphics backend", mode: "GRAPHICS", method: "GCREATED", loaded: true},
		{name: "unguarded method", mode: "WINAPI", method: "SPRITEMOVE", loaded: true},
		{name: "unloaded", mode: "WINAPI", method: "GCREATED", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := LegacyWinAPIGraphicsGuard(RuntimeSettings{Loaded: test.loaded, TextDrawingMode: test.mode}, test.method)
			if got != test.want {
				t.Fatalf("guard = %v, want %v", got, test.want)
			}
		})
	}
}

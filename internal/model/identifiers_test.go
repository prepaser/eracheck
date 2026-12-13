package model

import "testing"

func TestIdentifierRejectsRuntimePunctuationAndLeadingDigits(t *testing.T) {
	for _, source := range []string{"123", "A.B", "A@B", "A:B", "A B", "A+B"} {
		if IsVariableIdentifier(source) || IsFunctionIdentifier(source) {
			t.Fatalf("%q was accepted as an identifier", source)
		}
	}
	for _, source := range []string{"VALUE", "VALUE_2", "名前", "VALUE\u00a0NBSP"} {
		if !IsVariableIdentifier(source) || !IsFunctionIdentifier(source) {
			t.Fatalf("%q was rejected as an identifier", source)
		}
	}
}

func TestPrivateVariableIdentifierRejectsBMPDecimalDigitStart(t *testing.T) {
	for _, source := range []string{"١VALUE", "１VALUE", "９VALUE"} {
		if IsPrivateVariableIdentifier(source) {
			t.Fatalf("%q was accepted as a private identifier", source)
		}
	}
	for _, source := range []string{"VALUE", "VALUE_2", "𐒠VALUE"} {
		if !IsPrivateVariableIdentifier(source) {
			t.Fatalf("%q was rejected as a private identifier", source)
		}
	}
}

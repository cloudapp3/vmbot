package detector

import (
	"strings"
	"unicode"
)

// NormalizeText strips zero-width / format obfuscation runes, normalizes full-width
// ASCII variants (such as "ＵＳＤＴ" or "ｔ.ｍｅ"), collapses whitespace, and lowercases.
func NormalizeText(input string) string {
	if input == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(input))
	lastSpace := true
	for _, r := range input {
		if isInvisibleObfuscationRune(r) {
			continue
		}
		// Convert full-width ASCII [0xFF01, 0xFF5E] to standard ASCII [0x21, 0x7E].
		if r >= 0xFF01 && r <= 0xFF5E {
			r = r - 0xFEE0
		}
		if unicode.IsSpace(r) {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		lastSpace = false
		b.WriteRune(unicode.ToLower(r))
	}
	return strings.TrimSpace(b.String())
}

// CompactText removes all spaces and punctuation separators often inserted between
// Chinese/English spam keywords (for example "看.我.简.介" -> "看我简介").
func CompactText(normalized string) string {
	var b strings.Builder
	b.Grow(len(normalized))
	for _, r := range normalized {
		if unicode.IsLetter(r) || unicode.IsNumber(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isInvisibleObfuscationRune(r rune) bool {
	if unicode.Is(unicode.Cf, r) {
		return true
	}
	switch r {
	case '\u200b', '\u200c', '\u200d', '\u2060', '\ufeff', '\u00ad', '\u180e':
		return true
	default:
		return false
	}
}

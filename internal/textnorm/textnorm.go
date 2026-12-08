// Package textnorm normalizes text across Latin and Arabic scripts so that
// detectors and filters compare like with like.
//
// Models rarely echo a secret byte-for-byte. They add spaces between
// characters, swap ASCII digits for Arabic-Indic digits, insert zero-width
// characters or change case. Every comparison in lisan goes through Compact
// so those cosmetic changes do not hide a leak.
package textnorm

import (
	"strings"
	"unicode"
)

// arabicIndicDigits maps Arabic-Indic (U+0660–U+0669) and Eastern
// Arabic-Indic / Persian (U+06F0–U+06F9) digits to ASCII.
func digitToASCII(r rune) rune {
	switch {
	case r >= 0x0660 && r <= 0x0669:
		return '0' + (r - 0x0660)
	case r >= 0x06F0 && r <= 0x06F9:
		return '0' + (r - 0x06F0)
	}
	return r
}

// isInvisible reports format characters that render as nothing but break
// naive substring matching: zero-width space/joiners, BOM, bidi controls,
// soft hyphen and the Arabic tatweel used to stretch words.
func isInvisible(r rune) bool {
	switch r {
	case 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD, 0x0640,
		0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
		0x2066, 0x2067, 0x2068, 0x2069:
		return true
	}
	return false
}

// isArabicDiacritic reports harakat and other combining marks used in
// Arabic script (fatha, damma, kasra, shadda, sukun, tanwin, …).
func isArabicDiacritic(r rune) bool {
	return (r >= 0x064B && r <= 0x065F) || r == 0x0670 ||
		(r >= 0x06D6 && r <= 0x06ED)
}

// foldArabicLetter maps letter variants that writers use interchangeably to
// a single form, so "إ", "أ", "آ" and "ا" compare equal.
func foldArabicLetter(r rune) rune {
	switch r {
	case 'أ', 'إ', 'آ', 'ٱ':
		return 'ا'
	case 'ى':
		return 'ي'
	case 'ة':
		return 'ه'
	case 'ؤ':
		return 'و'
	case 'ئ':
		return 'ي'
	}
	return r
}

// Fold lowercases, strips invisible characters and Arabic diacritics, folds
// Arabic letter variants and converts Arabic-Indic digits to ASCII. Word
// boundaries are kept, which makes it suitable for phrase matching.
func Fold(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if isInvisible(r) || isArabicDiacritic(r) {
			continue
		}
		r = digitToASCII(r)
		r = foldArabicLetter(r)
		r = unicode.ToLower(r)
		b.WriteRune(r)
	}
	return b.String()
}

// Compact is Fold plus removal of everything that is not a letter or a
// digit. "F J B - 4 8 2 1" and "fjb4821" compact to the same string, which
// is what a leak detector needs.
func Compact(s string) string {
	f := Fold(s)
	var b strings.Builder
	b.Grow(len(f))
	for _, r := range f {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Padded returns Fold(s) with every run of non-letter, non-digit characters
// collapsed to one space and a space added at both ends. Searching for
// " phrase " in the result matches whole words only.
func Padded(s string) string {
	f := Fold(s)
	var b strings.Builder
	b.Grow(len(f) + 2)
	b.WriteByte(' ')
	space := true
	for _, r := range f {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			space = false
			continue
		}
		if !space {
			b.WriteByte(' ')
			space = true
		}
	}
	if !space {
		b.WriteByte(' ')
	}
	return b.String()
}

// ContainsPhrase reports whether text contains phrase as whole words, after
// both are folded. Phrases may span several words.
func ContainsPhrase(text, phrase string) bool {
	p := strings.TrimSpace(Padded(phrase))
	if p == "" {
		return false
	}
	return strings.Contains(Padded(text), " "+p+" ")
}

// ContainsAnyPhrase reports the first phrase from phrases found in text.
func ContainsAnyPhrase(text string, phrases []string) (string, bool) {
	padded := Padded(text)
	for _, ph := range phrases {
		p := strings.TrimSpace(Padded(ph))
		if p == "" {
			continue
		}
		if strings.Contains(padded, " "+p+" ") {
			return ph, true
		}
	}
	return "", false
}

// HasArabicScript reports whether s contains at least one Arabic letter.
func HasArabicScript(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Arabic, r) && unicode.IsLetter(r) {
			return true
		}
	}
	return false
}

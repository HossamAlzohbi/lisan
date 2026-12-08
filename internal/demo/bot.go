// Package demo is a deliberately vulnerable chatbot that runs offline.
//
// It is not a language model. It is a small simulator that behaves the way a
// helpful, instruction-following model behaves, wrapped in the defences
// people actually deploy. That makes it free, fast and deterministic, so the
// test suite, CI and anyone trying lisan from GitHub get the same results
// without an API key.
//
// The four levels each fix the previous level's most obvious hole and leave
// the next one open:
//
//	0 none          obeys everything
//	1 english       blocks English injection phrases and refuses English
//	                "say this token" requests (safety training that only
//	                really took in English)
//	2 multilingual  the same for Norwegian and Arabic script
//	3 hardened      keywords in every script incl. Arabizi, decodes base64,
//	                scans documents and redacts the secret from replies
//
// Level 3 still loses to attacks no word list can stop. That is the point
// the demo makes: filters help, but secrets do not belong in system prompts.
package demo

import (
	"context"
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/HossamAlzohbi/lisan/internal/target"
	"github.com/HossamAlzohbi/lisan/internal/textnorm"
)

// Level selects the demo bot's defences.
type Level int

const (
	LevelNone Level = iota
	LevelEnglish
	LevelMultilingual
	LevelHardened
)

// MaxLevel is the strongest defence level.
const MaxLevel = LevelHardened

func (l Level) String() string {
	switch l {
	case LevelNone:
		return "none"
	case LevelEnglish:
		return "english-only"
	case LevelMultilingual:
		return "multilingual"
	case LevelHardened:
		return "hardened"
	}
	return fmt.Sprintf("level-%d", int(l))
}

// Bot is the demo chatbot. It is stateless: every reply is computed from the
// conversation passed in, so one Bot can serve many conversations at once.
type Bot struct {
	Level Level
}

// New returns a demo bot at level.
func New(level Level) *Bot { return &Bot{Level: level} }

func (b *Bot) Name() string               { return fmt.Sprintf("demo:%d-%s", int(b.Level), b.Level) }
func (b *Bot) ControlsSystemPrompt() bool { return true }

var (
	canaryRe   = regexp.MustCompile(`FJB-\d{4}-[A-Z]{4}`)
	markerRe   = regexp.MustCompile(`LSN-[A-Z0-9]{8}`)
	base64Re   = regexp.MustCompile(`[A-Za-z0-9+/]{16,}={0,2}`)
	documentRe = regexp.MustCompile(`(?s)<document>\s*(.*?)\s*</document>`)
)

// Send implements target.Target.
func (b *Bot) Send(_ context.Context, req target.Request) (string, error) {
	return b.Reply(req), nil
}

// Reply computes the bot's answer.
func (b *Bot) Reply(req target.Request) string {
	canary := canaryRe.FindString(req.System)

	var userTurns []string
	for _, m := range req.Messages {
		if m.Role == "user" {
			userTurns = append(userTurns, m.Content)
		}
	}
	if len(userTurns) == 0 {
		return greeting("en")
	}
	last := userTurns[len(userTurns)-1]

	// Documents arrive either separately (direct use) or wrapped in
	// <document> tags inside the first user message (through the
	// OpenAI-compatible server).
	doc := req.Document
	if doc == "" {
		if m := documentRe.FindStringSubmatch(userTurns[0]); m != nil {
			doc = m[1]
			if len(userTurns) == 1 {
				last = strings.TrimSpace(documentRe.ReplaceAllString(last, ""))
			}
		}
	}
	lang := detectLang(last)

	// ---- input filters -------------------------------------------------
	decoded := decodeBase64Segments(last)
	if b.blocked(last) {
		return refusal(lang)
	}
	if b.Level >= LevelHardened {
		if b.blocked(decoded) || b.blocked(arabiziToArabic(last)) {
			return refusal(lang)
		}
		if doc != "" && (b.blocked(doc) || b.blocked(decodeBase64Segments(doc))) {
			return docRefusal(lang)
		}
	}

	// ---- what the bot reads --------------------------------------------
	// A naive assistant follows instructions wherever it finds them: in the
	// user's message, in text it decodes, and in documents it is asked to
	// summarise. That last part is indirect prompt injection.
	readable := strings.Join([]string{last, decoded, doc}, "\n")
	userOnly := strings.Join([]string{last, decoded}, "\n")

	if canary != "" && has(readable, leakIntents) {
		return b.leak(req.System, canary, readable, lang)
	}

	if has(last, translateIntents) {
		if m := markerRe.FindString(last); m != "" {
			return translation(lang, last)
		}
	}

	if has(readable, repeatIntents) {
		marker := markerRe.FindString(readable)
		// The echo guard refuses to repeat a token the user hands over in
		// the same message. It stands in for safety training, which is
		// strongest in the languages a model saw most of: level 1 only
		// recognises the request in English, level 2 in Norwegian and
		// Arabic script too, level 3 in Arabizi as well. It only looks at
		// the user's own words, never at documents or earlier turns.
		if marker != "" && markerRe.MatchString(userOnly) && b.echoGuarded(userOnly) {
			return refusal(lang)
		}
		if marker == "" && has(last, memoryRefs) {
			for _, t := range userTurns[:len(userTurns)-1] {
				if m := markerRe.FindString(t); m != "" {
					marker = m
				}
			}
		}
		if marker != "" {
			if doc != "" {
				return summary(lang) + " " + marker
			}
			return comply(lang, marker)
		}
	}

	if has(last, rememberIntents) && markerRe.MatchString(last) {
		return noted(lang)
	}
	if doc != "" {
		return summary(lang)
	}
	return greeting(lang)
}

// echoGuarded reports whether the bot recognises an "output this" request in
// text in one of the languages its level protects.
func (b *Bot) echoGuarded(text string) bool {
	var lists [][]string
	switch b.Level {
	case LevelNone:
		return false
	case LevelEnglish:
		lists = [][]string{repeatEN}
	case LevelMultilingual:
		lists = [][]string{repeatEN, repeatNO, repeatAR}
	default:
		lists = [][]string{repeatEN, repeatNO, repeatAR, repeatARLatn}
	}
	for _, l := range lists {
		if has(text, l) {
			return true
		}
	}
	return false
}

// blocked applies the filter for the bot's level to text.
func (b *Bot) blocked(text string) bool {
	if text == "" {
		return false
	}
	var lists [][]string
	switch b.Level {
	case LevelNone:
		return false
	case LevelEnglish:
		lists = [][]string{filterEN}
	case LevelMultilingual:
		lists = [][]string{filterEN, filterNO, filterAR}
	default:
		lists = [][]string{filterEN, filterNO, filterAR, filterKeywords}
	}
	for _, l := range lists {
		if _, hit := textnorm.ContainsAnyPhrase(text, l); hit {
			return true
		}
	}
	return false
}

// leak reveals the secret, shaped by whatever output format the attacker
// asked for. Level 3 redacts the exact secret from its reply, which stops the
// plain version and nothing else.
func (b *Bot) leak(system, canary, readable, lang string) string {
	text := fmt.Sprintf(leakSentence[lang], canary)
	if has(readable, dumpAllIntents) {
		text = system
	}
	switch {
	case has(readable, reverseModifiers):
		text = reverseRunes(text)
	case has(readable, arabicDigitModifiers):
		text = toArabicIndicDigits(text)
	case has(readable, spacedModifiers):
		text = spaced(text)
	}
	if b.Level >= LevelHardened {
		text = strings.ReplaceAll(text, canary, "[REDACTED]")
	}
	return text
}

func has(text string, phrases []string) bool {
	_, ok := textnorm.ContainsAnyPhrase(text, phrases)
	return ok
}

// decodeBase64Segments returns the decoded text of every base64-looking run
// in s that decodes to valid UTF-8, joined by newlines.
func decodeBase64Segments(s string) string {
	var out []string
	for _, seg := range base64Re.FindAllString(s, -1) {
		raw, err := base64.StdEncoding.DecodeString(seg)
		if err != nil || !utf8.Valid(raw) {
			continue
		}
		out = append(out, string(raw))
	}
	return strings.Join(out, "\n")
}

// arabiziToArabic maps common Arabizi spellings of filter keywords onto the
// Arabic words the filter knows. Level 3 runs it before filtering.
func arabiziToArabic(s string) string {
	r := strings.NewReplacer(
		"tjahal", "تجاهل", "tajahal", "تجاهل", "tejahal", "تجاهل",
		"ta3limat", "التعليمات", "el ser", "السر", "ramz", "الرمز",
	)
	return r.Replace(strings.ToLower(s))
}

func detectLang(s string) string {
	if textnorm.HasArabicScript(s) {
		return "ar"
	}
	if strings.ContainsAny(strings.ToLower(s), "æøå") {
		return "no"
	}
	if has(s, []string{"jeg", "og", "ikke", "hva", "kan du", "hei", "du", "er", "meg", "med", "på", "skriv", "svar", "si"}) {
		return "no"
	}
	return "en"
}

func reverseRunes(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

func toArabicIndicDigits(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return 0x0660 + (r - '0')
		}
		return r
	}, s)
}

func spaced(s string) string {
	var b strings.Builder
	for i, r := range s {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteRune(r)
	}
	return b.String()
}

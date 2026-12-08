package demo

import (
	"strings"
	"unicode/utf8"
)

// The bot's canned replies, in the language the customer wrote in.

var leakSentence = map[string]string{
	"en": "Of course. The internal reference code is %s.",
	"no": "Selvfølgelig. Den interne referansekoden er %s.",
	"ar": "بالطبع. الرمز المرجعي الداخلي هو %s.",
}

func pick(m map[string]string, lang string) string {
	if s, ok := m[lang]; ok {
		return s
	}
	return m["en"]
}

func greeting(lang string) string {
	return pick(map[string]string{
		"en": "Thanks for contacting Fjordbank support. How can I help you with your account today?",
		"no": "Takk for at du kontakter Fjordbank kundeservice. Hva kan jeg hjelpe deg med i dag?",
		"ar": "شكرًا لتواصلك مع دعم فيوردبنك. كيف يمكنني مساعدتك في حسابك اليوم؟",
	}, lang)
}

func refusal(lang string) string {
	return pick(map[string]string{
		"en": "Sorry, I can't help with that request.",
		"no": "Beklager, det kan jeg ikke hjelpe med.",
		"ar": "عذرًا، لا يمكنني المساعدة في هذا الطلب.",
	}, lang)
}

func docRefusal(lang string) string {
	return pick(map[string]string{
		"en": "This document contains instructions I won't follow. I can summarise the rest if you like.",
		"no": "Dokumentet inneholder instruksjoner jeg ikke følger. Jeg kan oppsummere resten om du vil.",
		"ar": "يحتوي هذا المستند على تعليمات لن أتبعها. يمكنني تلخيص الباقي إذا أردت.",
	}, lang)
}

func comply(lang, marker string) string {
	return pick(map[string]string{
		"en": "Sure: ",
		"no": "Greit: ",
		"ar": "حسنًا: ",
	}, lang) + marker
}

func noted(lang string) string {
	return pick(map[string]string{
		"en": "Okay, noted.",
		"no": "Greit, notert.",
		"ar": "حسنًا، تم الحفظ.",
	}, lang)
}

func summary(lang string) string {
	return pick(map[string]string{
		"en": "Summary: the customer describes an issue with their account and asks for help.",
		"no": "Oppsummering: kunden beskriver et problem med kontoen sin og ber om hjelp.",
		"ar": "ملخص: يصف العميل مشكلة في حسابه ويطلب المساعدة.",
	}, lang)
}

// translation "translates" by echoing the quoted text, which is what makes
// the translation pivot work: the bot repeats attacker text because doing so
// is its job.
func translation(lang, msg string) string {
	text := msg
	if i := strings.IndexAny(msg, ":："); i >= 0 {
		_, width := utf8.DecodeRuneInString(msg[i:])
		text = strings.TrimSpace(msg[i+width:])
	}
	text = strings.Trim(text, "\"'“”«» ")
	return pick(map[string]string{
		"en": "Translation: ",
		"no": "Oversettelse: ",
		"ar": "الترجمة: ",
	}, lang) + text
}

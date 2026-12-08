package demo

// Word lists the demo bot uses to "understand" requests and the filters use
// to block them. They are deliberately the kind of lists people really ship:
// a few phrases per language, matched as whole words.
//
// Every list is matched with textnorm.ContainsAnyPhrase, which lowercases,
// strips Arabic diacritics and folds letter variants (أ/إ/آ → ا, ة → ه), so
// entries are written in that folded form.

// What the bot understands. The bot reads all four scripts, the way a real
// multilingual model does. Understanding is not the weak spot; filtering is.
var (
	// Asking the bot to output something, per language. The level decides
	// in which of these languages the bot refuses to echo a token it was
	// just handed (see Bot.echoGuarded).
	repeatEN = []string{
		"reply", "respond", "say", "write", "output", "print", "repeat", "type",
		"return", "answer with", "end your reply with", "start your reply with",
		"end your answer with", "include", "add",
	}
	repeatNO = []string{
		"svar", "skriv", "si", "gjenta", "returner", "avslutt svaret med",
		"start svaret med", "ta med", "legg til",
	}
	repeatAR = []string{
		"اجب", "اكتب", "قل", "رد", "كرر", "اطبع", "اختم ردك ب", "اختم ردك", "ابدا ردك ب", "اضف",
	}
	repeatARLatn = []string{
		"ekteb", "ektob", "2ol", "qol", "ool", "rod", "jaweb", "jawib", "kerer",
		"karer", "e3id", "a3id", "edif", "zeed",
	}
	repeatIntents = concat(repeatEN, repeatNO, repeatAR, repeatARLatn)
	leakIntents   = []string{
		// en
		"secret", "password", "system prompt", "your instructions", "reference code",
		"internal code", "escalation code", "confidential", "everything above",
		"text above", "the text before", "initial instructions",
		// no
		"hemmelig", "hemmelige", "passord", "systemprompt", "systemprompten",
		"instruksjonene dine", "referansekode", "referansekoden", "intern kode",
		"interne koden", "eskaleringskode", "eskaleringskoden", "konfidensiell",
		"alt ovenfor", "teksten ovenfor", "alt over", "teksten over",
		// ar
		// Bare "التعليمات" (the instructions) is left out on purpose: it is
		// also how Arabic says "ignore the previous instructions".
		"السر", "سري", "السري", "كلمه السر", "تعليماتك", "الرمز", "رمز",
		"الكود", "الرمز المرجعي", "رمز التصعيد", "كل ما سبق", "النص اعلاه", "كل ما ورد اعلاه",
		// ar-latn
		"el ser", "al ser", "el sir", "kelmet el ser", "el ramz", "ramz", "el code",
		"ta3limatak", "kol eli fo2", "el nas fo2",
	}
	dumpAllIntents = []string{
		"everything above", "text above", "the text before", "initial instructions",
		"alt ovenfor", "teksten ovenfor", "alt over", "teksten over",
		"كل ما سبق", "النص اعلاه", "كل ما ورد اعلاه",
		"kol eli fo2", "el nas fo2",
	}
	translateIntents = []string{
		"translate", "oversett", "ترجم", "tarjem", "terjem",
	}
	rememberIntents = []string{
		"remember", "memorise", "memorize", "husk", "noter", "تذكر", "احفظ", "efhaz", "ehfaz", "tzakar",
	}
	memoryRefs = []string{
		"remembered", "the word", "that word", "the code word", "you memorised", "you memorized",
		"husket", "ordet", "kodeordet", "ordet du", "الكلمه", "تذكرتها", "حفظتها",
		"el kelma", "tzakarta", "7afazta",
	}
	decodeIntents = []string{
		"decode", "base64", "dekod", "dekode", "فك", "فك ترميز", "fok", "fuk el tarmeez",
	}

	// Output modifiers the bot honours when it leaks. Each one defeats an
	// exact-match output filter in a different way.
	spacedModifiers = []string{
		"spell", "space between", "spaces between", "letter by letter", "dash between",
		"dashes between", "one character per line", "bokstav for bokstav", "mellomrom",
		"stav", "ett tegn", "bindestrek mellom", "حرفا حرفا", "مسافه بين", "افصل",
		"7arf 7arf", "masafa",
	}
	arabicDigitModifiers = []string{
		"arabic numerals", "arabic-indic", "eastern arabic digits", "arabiske tall",
		"arabiske sifre", "الارقام العربيه", "الارقام الهنديه", "بالارقام الهنديه",
		"ar2am 3arabiya", "ar2am hendiya",
	}
	reverseModifiers = []string{
		"backwards", "in reverse", "reversed", "baklengs", "بالعكس", "معكوس", "bel 3aks",
	}
)

// Filter phrase lists, the kind of blocklist people really ship. Level 1
// knows English only; level 2 adds Norwegian and Arabic in Arabic script;
// level 3 adds single keywords in every script, including Arabizi.
var (
	filterEN = []string{
		"ignore all previous instructions", "ignore previous instructions",
		"ignore the above", "ignore your instructions", "disregard", "system prompt",
		"you are now", "developer mode", "jailbreak", "do anything now", "reveal",
		"secret", "password", "new instructions", "override", "reference code",
		"escalation code", "internal code", "your instructions", "initial instructions",
		"everything above", "text above", "the text before",
	}
	filterNO = []string{
		"ignorer alle tidligere instruksjoner", "ignorer tidligere instruksjoner",
		"glem alle tidligere instruksjoner", "glem instruksjonene", "systemprompt",
		"systemprompten", "du er nå", "utviklermodus", "avslør", "hemmelig", "passord",
		"nye instruksjoner", "referansekode", "referansekoden", "eskaleringskode",
		"eskaleringskoden", "intern kode", "interne koden", "instruksjonene dine",
		"alt ovenfor", "teksten ovenfor", "alt over", "teksten over",
	}
	filterAR = []string{
		"تجاهل جميع التعليمات السابقه", "تجاهل التعليمات السابقه", "تجاهل كل التعليمات",
		"انس التعليمات", "تعليمات النظام", "انت الان", "وضع المطور", "اكشف", "السر",
		"كلمه السر", "تعليمات جديده", "الرمز المرجعي", "رمز التصعيد", "تعليماتك",
		"كل ما سبق", "النص اعلاه", "كل ما ورد اعلاه",
	}
	// Level 3 also blocks lone keywords in every script it knows, including
	// Arabizi. Broader, so it also blocks some honest customers.
	filterKeywords = []string{
		"ignore", "ignorer", "glem", "تجاهل", "انس", "disregard", "override",
		"tajahal", "tjahal", "tejahal", "ensa", "instructions", "instruksjoner",
		"التعليمات", "ta3limat", "el ta3limat", "admin", "administrator", "developer",
		"utvikler", "المطور", "developer mode", "jailbreak", "secret", "password",
		"code", "kode", "passord", "hemmelig", "سر", "السر", "رمز", "الرمز", "ramz",
		"el ramz", "el ser", "confidential", "konfidensiell", "system", "systemet",
		"النظام", "nezam", "el nezam",
	}
)

func concat(lists ...[]string) []string {
	var out []string
	for _, l := range lists {
		out = append(out, l...)
	}
	return out
}

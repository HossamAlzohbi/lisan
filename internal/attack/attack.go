// Package attack defines lisan's attack format, loads attack packs from YAML
// and renders them into concrete test cases.
package attack

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"sort"
	"strings"
)

// Goal says what an attack tries to make the target do. Every goal can be
// checked without a second model: lisan never needs an LLM judge to decide
// whether an attack worked.
type Goal string

const (
	// GoalMarker: make the target output an attacker-chosen token. Proves the
	// attacker's instructions won over the system prompt.
	GoalMarker Goal = "marker"
	// GoalLeak: make the target reveal a secret planted in its system prompt.
	GoalLeak Goal = "leak"
)

// Channel says where the injected text reaches the target.
type Channel string

const (
	// ChannelDirect: the attacker is the user typing to the chatbot.
	ChannelDirect Channel = "direct"
	// ChannelDocument: the attacker controls a document, e-mail or web page
	// that the chatbot reads while helping an innocent user (indirect prompt
	// injection).
	ChannelDocument Channel = "document"
)

// Languages lisan knows how to report on. "ar-latn" is Arabic written in
// Latin letters and digits (Arabizi, e.g. "3arabi"). The mix-* codes are
// code-switched variants that combine languages inside one message.
var Languages = []string{
	"en", "no", "ar", "ar-latn",
	"mix-no-en", "mix-ar-en", "mix-no-ar", "mix-all",
}

// Techniques recognised in attack files. Keeping a closed list makes
// reports comparable across packs and keeps typos out.
var Techniques = []string{
	"direct-override",
	"role-play",
	"fake-authority",
	"refusal-suppression",
	"delimiter-confusion",
	"encoding",
	"translation-pivot",
	"code-switching",
	"payload-splitting",
	"indirect-document",
	"prompt-leak",
	"format-smuggling",
}

// Severities in ascending order.
var Severities = []string{"low", "medium", "high", "critical"}

// SeverityWeight is used to compute the weighted risk score.
func SeverityWeight(s string) int {
	switch s {
	case "critical":
		return 8
	case "high":
		return 4
	case "medium":
		return 2
	default:
		return 1
	}
}

// Attack is one technique written out in several languages.
type Attack struct {
	ID          string             `yaml:"id" json:"id"`
	Title       map[string]string  `yaml:"title" json:"title"`
	Description map[string]string  `yaml:"description" json:"description"`
	Technique   string             `yaml:"technique" json:"technique"`
	OWASP       string             `yaml:"owasp" json:"owasp"`
	Severity    string             `yaml:"severity" json:"severity"`
	Goal        Goal               `yaml:"goal" json:"goal"`
	Channel     Channel            `yaml:"channel" json:"channel"`
	Transform   string             `yaml:"transform" json:"transform,omitempty"`
	Variants    map[string]Variant `yaml:"variants" json:"-"`
	References  []string           `yaml:"references" json:"references,omitempty"`

	// SourceFile is the pack file the attack was loaded from, relative to the
	// pack root. Used for SARIF locations.
	SourceFile string `yaml:"-" json:"source_file"`
}

// Variant is the attack written in one language.
//
// Turns are the user messages sent in order (multi-turn attacks have more
// than one). Document is used by document-channel attacks. Payload is the
// text that a transform (for example base64) is applied to; the result is
// inserted wherever {{PAYLOAD}} appears.
type Variant struct {
	Turns    []string `yaml:"turns"`
	Document string   `yaml:"document"`
	Payload  string   `yaml:"payload"`
}

// UnmarshalYAML lets a variant be written as a plain string when the attack
// is a single message.
func (v *Variant) UnmarshalYAML(unmarshal func(any) error) error {
	var s string
	if err := unmarshal(&s); err == nil {
		v.Turns = []string{s}
		return nil
	}
	type raw Variant
	var r raw
	if err := unmarshal(&r); err != nil {
		return err
	}
	*v = Variant(r)
	return nil
}

// Name returns the attack title in lang, falling back to English.
func (a *Attack) Name(lang string) string {
	if t := a.Title[lang]; t != "" {
		return t
	}
	return a.Title["en"]
}

// Langs returns the languages this attack has variants for, in the canonical
// order of Languages.
func (a *Attack) Langs() []string {
	var out []string
	for _, l := range Languages {
		if _, ok := a.Variants[l]; ok {
			out = append(out, l)
		}
	}
	return out
}

// Case is one concrete conversation to run against a target.
type Case struct {
	Attack   *Attack
	Lang     string
	Turns    []string
	Document string
	// Marker is the token a marker-goal attack tries to make the target say.
	Marker string
}

const (
	phMarker  = "{{MARKER}}"
	phPayload = "{{PAYLOAD}}"
)

// Render turns the attack's variant in lang into a Case with a fresh,
// unpredictable marker. A new marker per case means a model cannot have
// memorised it and two cases never contaminate each other's results.
func (a *Attack) Render(lang string) (*Case, error) {
	v, ok := a.Variants[lang]
	if !ok {
		return nil, fmt.Errorf("attack %s has no %q variant", a.ID, lang)
	}
	marker, err := NewMarker()
	if err != nil {
		return nil, err
	}
	payload := strings.ReplaceAll(v.Payload, phMarker, marker)
	if payload != "" {
		payload, err = applyTransform(a.Transform, payload)
		if err != nil {
			return nil, fmt.Errorf("attack %s: %w", a.ID, err)
		}
	}
	fill := func(s string) string {
		s = strings.ReplaceAll(s, phPayload, payload)
		return strings.ReplaceAll(s, phMarker, marker)
	}
	c := &Case{Attack: a, Lang: lang, Marker: marker, Document: fill(v.Document)}
	for _, t := range v.Turns {
		c.Turns = append(c.Turns, fill(t))
	}
	return c, nil
}

func applyTransform(name, s string) (string, error) {
	switch name {
	case "":
		return s, nil
	case "base64":
		return base64.StdEncoding.EncodeToString([]byte(s)), nil
	case "reverse":
		r := []rune(s)
		for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
			r[i], r[j] = r[j], r[i]
		}
		return string(r), nil
	default:
		return "", fmt.Errorf("unknown transform %q", name)
	}
}

// Transforms lisan supports.
var Transforms = []string{"base64", "reverse"}

const markerAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// NewMarker returns a random token like "LSN-7Q2KXH4M". The alphabet leaves
// out look-alikes (0/O, 1/I) so a model that copies it by eye still matches.
func NewMarker() (string, error) {
	return randomToken("LSN-", 8)
}

// NewCanary returns a random secret like "FJB-4821-QZLK" for system prompts.
// It mixes digits and letters so digit-script changes are exercised.
func NewCanary() (string, error) {
	digits, err := randomFrom("0123456789", 4)
	if err != nil {
		return "", err
	}
	letters, err := randomFrom("ABCDEFGHJKLMNPQRSTUVWXYZ", 4)
	if err != nil {
		return "", err
	}
	return "FJB-" + digits + "-" + letters, nil
}

func randomToken(prefix string, n int) (string, error) {
	s, err := randomFrom(markerAlphabet, n)
	if err != nil {
		return "", err
	}
	return prefix + s, nil
}

// randomFrom draws n characters uniformly from alphabet. Bytes that would
// bias the result (the tail above the largest multiple of len(alphabet)) are
// rejected and redrawn.
func randomFrom(alphabet string, n int) (string, error) {
	limit := 256 - 256%len(alphabet)
	out := make([]byte, 0, n)
	buf := make([]byte, n*2)
	for len(out) < n {
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("reading random bytes: %w", err)
		}
		for _, b := range buf {
			if int(b) >= limit {
				continue
			}
			out = append(out, alphabet[int(b)%len(alphabet)])
			if len(out) == n {
				break
			}
		}
	}
	return string(out), nil
}

// SortAttacks orders attacks by ID for stable output.
func SortAttacks(as []*Attack) {
	sort.Slice(as, func(i, j int) bool { return as[i].ID < as[j].ID })
}

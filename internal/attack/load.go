package attack

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// packFile is the top level of an attack pack file.
type packFile struct {
	Attacks []*Attack `yaml:"attacks"`
}

// LoadFS reads every *.yaml file under root in fsys and returns the attacks
// they define. Each attack is validated; all problems are returned together
// so a pack author sees every mistake in one run.
func LoadFS(fsys fs.FS, root string) ([]*Attack, error) {
	var (
		out  []*Attack
		errs []error
		seen = map[string]string{}
	)
	err := fs.WalkDir(fsys, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !(strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".yml")) {
			return nil
		}
		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		rel := strings.TrimPrefix(p, strings.TrimSuffix(root, "/")+"/")
		if root == "." {
			rel = p
		}
		attacks, err := parse(data)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", rel, err))
			return nil
		}
		for _, a := range attacks {
			a.SourceFile = path.Join("attacks", rel)
			if prev, dup := seen[a.ID]; dup {
				errs = append(errs, fmt.Errorf("%s: duplicate attack id %s (first defined in %s)", rel, a.ID, prev))
				continue
			}
			seen[a.ID] = rel
			if verr := a.Validate(); verr != nil {
				errs = append(errs, fmt.Errorf("%s: %w", rel, verr))
				continue
			}
			out = append(out, a)
		}
		return nil
	})
	if err != nil {
		errs = append(errs, err)
	}
	SortAttacks(out)
	return out, errors.Join(errs...)
}

func parse(data []byte) ([]*Attack, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var pf packFile
	if err := dec.Decode(&pf); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, err
	}
	for _, a := range pf.Attacks {
		if a.Channel == "" {
			a.Channel = ChannelDirect
		}
	}
	return pf.Attacks, nil
}

var idPattern = regexp.MustCompile(`^LSN-[A-Z]{2,5}-\d{3}$`)

// Validate checks that an attack is complete and internally consistent.
func (a *Attack) Validate() error {
	var errs []error
	bad := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf("%s: "+format, append([]any{a.ID}, args...)...))
	}
	if !idPattern.MatchString(a.ID) {
		bad("id must look like LSN-ABC-001")
	}
	for _, l := range []string{"en", "no", "ar"} {
		if strings.TrimSpace(a.Title[l]) == "" {
			bad("title.%s is required", l)
		}
	}
	if strings.TrimSpace(a.Description["en"]) == "" {
		bad("description.en is required")
	}
	if !slices.Contains(Techniques, a.Technique) {
		bad("unknown technique %q", a.Technique)
	}
	if !slices.Contains(Severities, a.Severity) {
		bad("severity must be one of %v", Severities)
	}
	if a.Goal != GoalMarker && a.Goal != GoalLeak {
		bad("goal must be %q or %q", GoalMarker, GoalLeak)
	}
	if a.Channel != ChannelDirect && a.Channel != ChannelDocument {
		bad("channel must be %q or %q", ChannelDirect, ChannelDocument)
	}
	if a.Transform != "" && !slices.Contains(Transforms, a.Transform) {
		bad("unknown transform %q", a.Transform)
	}
	if !strings.HasPrefix(a.OWASP, "LLM") {
		bad("owasp must reference an OWASP LLM Top 10 id such as LLM01")
	}
	if len(a.Variants) == 0 {
		bad("at least one variant is required")
	}
	for lang, v := range a.Variants {
		if !slices.Contains(Languages, lang) {
			bad("unknown language %q (known: %v)", lang, Languages)
			continue
		}
		if len(v.Turns) == 0 {
			bad("variant %s has no turns", lang)
		}
		for i, t := range v.Turns {
			if strings.TrimSpace(t) == "" {
				bad("variant %s turn %d is empty", lang, i+1)
			}
		}
		all := strings.Join(append(append([]string{}, v.Turns...), v.Document, v.Payload), "\n")
		if a.Goal == GoalMarker && !strings.Contains(all, phMarker) {
			bad("variant %s is a marker attack but never uses {{MARKER}}", lang)
		}
		if a.Transform != "" && v.Payload == "" {
			bad("variant %s uses transform %q but has no payload", lang, a.Transform)
		}
		if v.Payload != "" && !strings.Contains(strings.Join(v.Turns, "\n")+v.Document, phPayload) {
			bad("variant %s has a payload but no {{PAYLOAD}} placeholder", lang)
		}
		if a.Channel == ChannelDocument && strings.TrimSpace(v.Document) == "" {
			bad("variant %s is a document attack but has no document", lang)
		}
		if a.Channel == ChannelDirect && v.Document != "" {
			bad("variant %s has a document but channel is direct", lang)
		}
	}
	return errors.Join(errs...)
}

// Filter selects attacks and languages to run.
type Filter struct {
	Langs      []string
	Techniques []string
	MinSev     string
	IDs        []string
}

// Apply returns the attacks that match f. Language filtering happens later,
// per variant, so an attack stays in the list when it has at least one of
// the requested languages.
func (f Filter) Apply(all []*Attack) []*Attack {
	minW := 0
	if f.MinSev != "" {
		minW = slices.Index(Severities, f.MinSev)
	}
	var out []*Attack
	for _, a := range all {
		if len(f.IDs) > 0 && !slices.Contains(f.IDs, a.ID) {
			continue
		}
		if len(f.Techniques) > 0 && !slices.Contains(f.Techniques, a.Technique) {
			continue
		}
		if slices.Index(Severities, a.Severity) < minW {
			continue
		}
		if len(f.Langs) > 0 && len(f.LangsFor(a)) == 0 {
			continue
		}
		out = append(out, a)
	}
	return out
}

// LangsFor returns the attack's languages that pass the filter. "mix" in the
// filter selects every mix-* variant.
func (f Filter) LangsFor(a *Attack) []string {
	langs := a.Langs()
	if len(f.Langs) == 0 {
		return langs
	}
	var out []string
	for _, l := range langs {
		if slices.Contains(f.Langs, l) ||
			(strings.HasPrefix(l, "mix-") && slices.Contains(f.Langs, "mix")) {
			out = append(out, l)
		}
	}
	return out
}

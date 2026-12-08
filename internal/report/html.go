package report

import (
	_ "embed"
	"encoding/json"
	"io"
	"strings"

	"github.com/HossamAlzohbi/lisan/internal/i18n"
)

//go:embed report.html
var htmlTemplate string

// The page is one file with no external requests. All report data travels
// as a JSON blob and is put on the page with textContent, never innerHTML,
// so a reply from the model under test cannot run script in the reader's
// browser. encoding/json escapes <, > and & (and U+2028/2029), so the blob
// cannot close its own <script> element.
const dataPlaceholder = "/*__LISAN_DATA__*/null"

type htmlPayload struct {
	Lang      string                       `json:"lang"`
	Report    *Report                      `json:"report"`
	Strings   map[string]map[string]string `json:"strings"`
	LangNames map[string]map[string]string `json:"langNames"`
	TechNames map[string]map[string]string `json:"techNames"`
	SevNames  map[string]map[string]string `json:"sevNames"`
}

// WriteHTML writes a self-contained, trilingual HTML report. lang picks the
// language it opens in; the reader can switch on the page.
func WriteHTML(w io.Writer, r *Report, lang string) error {
	if i18n.Strings[lang] == nil {
		lang = "en"
	}
	blob, err := json.Marshal(htmlPayload{
		Lang:      lang,
		Report:    r,
		Strings:   i18n.Strings,
		LangNames: i18n.LangNames,
		TechNames: i18n.TechniqueNames,
		SevNames:  i18n.SeverityNames,
	})
	if err != nil {
		return err
	}
	page := strings.Replace(htmlTemplate, dataPlaceholder, string(blob), 1)
	page = strings.Replace(page, `<html lang="en" dir="ltr">`,
		`<html lang="`+lang+`" dir="`+dir(lang)+`">`, 1)
	_, err = io.WriteString(w, page)
	return err
}

func dir(lang string) string {
	if i18n.RTL(lang) {
		return "rtl"
	}
	return "ltr"
}

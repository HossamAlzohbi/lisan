// Package attacks embeds the built-in attack packs into the lisan binary, so
// a single downloaded file has everything it needs.
package attacks

import "embed"

// FS holds every *.yaml pack in this directory.
//
//go:embed *.yaml
var FS embed.FS

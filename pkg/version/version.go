// Package version carries the release string.
package version

import (
	_ "embed"
	"strings"
)

// The file is named "version" and sits next to this source file. An embed
// pattern cannot reach outside its own package directory, which is why the file is
// embedded here rather than from cmd/.
//
//go:embed version
var raw string

// Version is the release string with the trailing newline removed.
var Version = strings.TrimSpace(raw)

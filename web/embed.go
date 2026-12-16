package web

import (
	"embed"
	"io/fs"
)

//go:embed all:dist*
var embeddedAssets embed.FS

// DistFS returns the embedded production UI filesystem (web/dist) when built,
// or (nil, false) when the UI has not been built yet.
func DistFS() (fs.FS, bool) {
	sub, err := fs.Sub(embeddedAssets, "dist")
	if err != nil {
		return nil, false
	}
	if _, err := fs.Stat(sub, "index.html"); err != nil {
		return nil, false
	}
	return sub, true
}

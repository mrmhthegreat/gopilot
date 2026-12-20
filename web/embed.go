// Package web embeds the frontend assets (CSS, JS, HTML templates) into the
// Master binary so it ships as a single file. No external file dependencies.
package web

import (
	"embed"
	"io/fs"
)

//go:embed static/* templates/*
var assets embed.FS

// StaticFS returns the embedded static files (CSS, JS) as an fs.FS.
func StaticFS() fs.FS {
	sub, _ := fs.Sub(assets, "static")
	return sub
}

// TemplateFS returns the embedded HTML templates as an fs.FS.
func TemplateFS() fs.FS {
	sub, _ := fs.Sub(assets, "templates")
	return sub
}

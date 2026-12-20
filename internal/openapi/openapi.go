// Package openapi embeds the GoPilot OpenAPI 3.1 spec (docs/openapi.yaml)
// into the master binary so /openapi.json and /docs (Swagger UI) can be served
// without an external file dependency (G104).
package openapi

import (
	_ "embed"
)

// SpecYAML is the raw YAML of docs/openapi.yaml, embedded at build time.
// Served as application/yaml at /openapi.json (the .json path is intentional:
// it's the canonical URL the Swagger UI fetches; the content type is what
// tells consumers how to parse it).
//
//go:embed openapi.yaml
var SpecYAML []byte

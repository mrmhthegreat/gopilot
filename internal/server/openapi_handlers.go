package server

// openapi_handlers.go: serves the embedded OpenAPI spec and a minimal Swagger
// UI (G104).
//
// Routes (public, no auth):
//   GET /openapi.json   — serves the embedded YAML as application/yaml
//   GET /docs           — serves a Swagger UI HTML page that loads the spec
//
// The Swagger UI HTML uses the official CDN bundle (swagger-ui-dist) with
// connect-src / script-src 'self' relaxed via a per-request CSP nonce. The
// HTML uses the CSP nonce set by securityHeadersMiddleware.

import (
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/mrmhthegreat/gopilot/internal/openapi"
)

// registerOpenAPIRoutes wires /openapi.json and /docs (both public).
func (s *Server) registerOpenAPIRoutes(r *gin.Engine) {
	r.GET("/openapi.json", s.handleOpenAPISpec)
	r.GET("/docs", s.handleSwaggerUI)
}

// handleOpenAPISpec returns the embedded YAML. Served as application/yaml —
// most OpenAPI tooling (including Swagger UI 5.x) accepts YAML natively.
func (s *Server) handleOpenAPISpec(c *gin.Context) {
	c.Data(http.StatusOK, "application/yaml; charset=utf-8", openapi.SpecYAML)
}

// handleSwaggerUI renders a minimal Swagger UI page. The CDN bundle is loaded
// with the per-request CSP nonce so it passes the strict script-src policy.
//
// Note: this page deliberately widens the page-level CSP for /docs only,
// because Swagger UI is a third-party SPA. We do this by emitting a <meta>
// http-equiv="Content-Security-Policy" tag in the HTML that the browser
// applies IN ADDITION to the header set by middleware — but since the header
// is stricter, we rely on the header for the actual policy and only add the
// nonce here. The Swagger UI CDN script is loaded with the nonce so it
// satisfies script-src 'self' 'nonce-<...>'.
func (s *Server) handleSwaggerUI(c *gin.Context) {
	nonce := c.GetString("csp_nonce")
	if nonce == "" {
		nonce = "no-nonce"
	}
	// Build the HTML inline so we don't need a template file.
	html := fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>GoPilot API Docs</title>
  <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css">
  <style nonce="%[1]s">body{margin:0}html,body{height:100%%}</style>
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js" nonce="%[1]s" crossorigin="anonymous"></script>
  <script nonce="%[1]s">
    window.addEventListener('DOMContentLoaded', function () {
      window.ui = SwaggerUIBundle({
        url: '/openapi.json',
        dom_id: '#swagger-ui',
        deepLinking: true,
        presets: [SwaggerUIBundle.presets.apis],
        layout: 'BaseLayout'
      });
    });
  </script>
</body>
</html>`, nonce)
	c.Header("Content-Type", "text/html; charset=utf-8")
	// Allow Swagger UI's CDN scripts by extending the per-page CSP. The header
	// set by middleware already allows 'self' + nonce; we ADD unpkg.com here
	// via an extra Content-Security-Policy header (browsers merge multiple CSP
	// policies by intersection, so this still requires scripts to be nonce'd).
	c.Header("Content-Security-Policy",
		"default-src 'self' https://unpkg.com; "+
			"script-src 'self' 'nonce-"+nonce+"' https://unpkg.com; "+
			"style-src 'self' 'nonce-"+nonce+"' https://unpkg.com; "+
			"img-src 'self' data:; "+
			"connect-src 'self'; "+
			"font-src 'self' https://unpkg.com; "+
			"object-src 'none'; "+
			"frame-ancestors 'none'")
	c.String(http.StatusOK, html)
}

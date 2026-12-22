// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

// TestStaticCaching: browsers keep the frontend's files whose name says which
// version they are, and no others, nor index.html in a missing one's place.
func TestStaticCaching(t *testing.T) {
	env := newEnv(t)
	env.srv.static = fstest.MapFS{
		"index.html":                      {Data: []byte("<head></head>")},
		"favicon.svg":                     {Data: []byte("<svg/>")},
		"assets/index-Abc.js":             {Data: []byte("1")},
		"assets/capture.worker-Abc.js":    {Data: []byte("1")},
		"wiregasm/LICENSE":                {Data: []byte("GPL")},
		"wiregasm/2.1.0/wiregasm.wasm.gz": {Data: []byte("1")},
	}
	e := env.srv.Echo()
	for path, keep := range map[string]bool{
		"/":                                false,
		"/favicon.svg":                     false,
		"/assets/index-Abc.js":             true,
		"/assets/index-gone.js":            false,
		"/assets/capture.worker-Abc.js":    false,
		"/wiregasm/LICENSE":                false,
		"/wiregasm/2.1.0/wiregasm.wasm.gz": true,
		"/wiregasm/2.0.0/wiregasm.wasm.gz": false,
	} {
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		cc := rec.Header().Get("Cache-Control")
		if rec.Code != http.StatusOK || strings.Contains(cc, "immutable") != keep || (!keep && cc != "no-cache") {
			t.Errorf("%s: %d, Cache-Control %q", path, rec.Code, cc)
		}
	}
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/assets/capture.worker-Abc.js", nil))
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "'wasm-unsafe-eval'") {
		t.Errorf("the worker's policy: %q", csp)
	}
}

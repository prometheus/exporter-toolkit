// Copyright 2026 The Prometheus Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLandingPageLinks(t *testing.T) {
	for _, tc := range []struct {
		name        string
		routePrefix string
		address     string
		wantHref    string
	}{
		{name: "relative", address: "metrics", wantHref: `href="/metrics"`},
		{name: "leading slash", address: "/metrics", wantHref: `href="/metrics"`},
		{name: "relative with prefix", routePrefix: "/prefix", address: "/metrics", wantHref: `href="/prefix/metrics"`},
		{name: "absolute", address: "https://example.com/docs", wantHref: `href="https://example.com/docs"`},
		{name: "absolute with prefix", routePrefix: "/prefix", address: "https://example.com/docs", wantHref: `href="https://example.com/docs"`},
		{name: "scheme relative", address: "//example.com/docs", wantHref: `href="//example.com/docs"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			links := []LandingLinks{{Address: tc.address, Text: "Link"}}
			h, err := NewLandingPage(LandingConfig{
				Name:        "test_exporter",
				RoutePrefix: tc.routePrefix,
				Links:       links,
			})
			if err != nil {
				t.Fatal(err)
			}
			if links[0].Address != tc.address {
				t.Errorf("caller's link address was modified: got %q, want %q", links[0].Address, tc.address)
			}

			path := tc.routePrefix
			if !strings.HasSuffix(path, "/") {
				path += "/"
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("got status %d, want %d", rec.Code, http.StatusOK)
			}
			if body := rec.Body.String(); !strings.Contains(body, tc.wantHref+">Link</a>") {
				t.Errorf("landing page does not contain %s, got:\n%s", tc.wantHref, body)
			}
		})
	}
}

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
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	// Client certificates in testdata. The CA that the test configurations
	// trust is client_selfsigned, so client2_selfsigned is a bad certificate.
	validClientCert = "client_selfsigned"
	badClientCert   = "client2_selfsigned"
	noClientCert    = ""
)

var anonymousProbePaths = []string{"/-/healthy", "/-/ready"}

func TestValidateAnonymousPaths(t *testing.T) {
	for _, tc := range []struct {
		name  string
		paths []string
		err   string
	}{
		{name: "unset"},
		{name: "probes", paths: anonymousProbePaths},
		{name: "root", paths: []string{"/"}},
		{name: "trailing slash", paths: []string{"/metrics/"}},
		{name: "dots inside a name", paths: []string{"/a.b/..c/d.."}},
		{name: "no leading slash", paths: []string{"healthy"}, err: "must start with '/'"},
		{name: "empty", paths: []string{""}, err: "must start with '/'"},
		{name: "full URL", paths: []string{"http://localhost/-/healthy"}, err: "must start with '/'"},
		{name: "second entry is bad", paths: []string{"/-/ready", "-/healthy"}, err: `"-/healthy"`},
		{name: "query", paths: []string{"/-/healthy?a=b"}, err: "query or a fragment"},
		{name: "fragment", paths: []string{"/-/healthy#a"}, err: "query or a fragment"},
		{name: "dot segment", paths: []string{"/-/./healthy"}, err: "'.' or '..'"},
		{name: "dot dot segment", paths: []string{"/-/healthy/../x"}, err: "'.' or '..'"},
		{name: "trailing dot dot", paths: []string{"/-/.."}, err: "'.' or '..'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateAnonymousPaths(tc.paths)
			switch {
			case tc.err == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.err != "" && err == nil:
				t.Fatalf("expected an error containing %q", tc.err)
			case tc.err != "" && !strings.Contains(err.Error(), tc.err):
				t.Fatalf("expected an error containing %q, got: %v", tc.err, err)
			}
		})
	}
}

func TestAnonymousPathsConfigFiles(t *testing.T) {
	for _, tc := range []struct {
		file string
		err  string
	}{
		{file: "testdata/web_config_anonymous_paths.good.yml"},
		{file: "testdata/web_config_anonymous_paths_noTLS.good.yml"},
		{file: "testdata/web_config_anonymous_paths_relative.bad.yml", err: "must start with '/'"},
		{file: "testdata/web_config_anonymous_paths_query.bad.yml", err: "query or a fragment"},
		{file: "testdata/web_config_anonymous_paths_dotdot.bad.yml", err: "'.' or '..'"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			err := Validate(tc.file)
			switch {
			case tc.err == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)):
				t.Fatalf("expected an error containing %q, got: %v", tc.err, err)
			}
		})
	}
}

func TestAllowAnonymousPaths(t *testing.T) {
	for _, tc := range []struct {
		name     string
		auth     string
		paths    []string
		wantAuth tls.ClientAuthType
	}{
		{name: "verify, no paths", auth: "RequireAndVerifyClientCert", wantAuth: tls.RequireAndVerifyClientCert},
		{name: "any, no paths", auth: "RequireAnyClientCert", wantAuth: tls.RequireAnyClientCert},
		{name: "verify", auth: "RequireAndVerifyClientCert", paths: anonymousProbePaths, wantAuth: tls.VerifyClientCertIfGiven},
		{name: "any", auth: "RequireAnyClientCert", paths: anonymousProbePaths, wantAuth: tls.RequestClientCert},
		{name: "legacy any", auth: "RequireClientCert", paths: anonymousProbePaths, wantAuth: tls.RequestClientCert},
		{name: "already optional", auth: "VerifyClientCertIfGiven", paths: anonymousProbePaths, wantAuth: tls.VerifyClientCertIfGiven},
		{name: "request", auth: "RequestClientCert", paths: anonymousProbePaths, wantAuth: tls.RequestClientCert},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Config{
				TLSConfig: TLSConfig{
					TLSCertPath: "testdata/server.crt",
					TLSKeyPath:  "testdata/server.key",
					ClientCAs:   "testdata/client_selfsigned.pem",
					ClientAuth:  tc.auth,
				},
				HTTPConfig: HTTPConfig{AnonymousPaths: tc.paths},
			}
			cfg, err := ConfigToTLSConfig(&c.TLSConfig)
			if err != nil {
				t.Fatal(err)
			}
			allowAnonymousPaths(cfg, c)
			if cfg.ClientAuth != tc.wantAuth {
				t.Fatalf("expected %v, got %v", tc.wantAuth, cfg.ClientAuth)
			}
		})
	}
}

// TestAllowAnonymousPathsAllowedSans checks that relaxing the client
// certificate policy does not turn a client without a certificate into a panic
// or a handshake error when client_allowed_sans is set, and that a certificate
// that is sent is still matched against the allowed names.
func TestAllowAnonymousPathsAllowedSans(t *testing.T) {
	c := &Config{
		TLSConfig: TLSConfig{
			TLSCertPath:       "testdata/server.crt",
			TLSKeyPath:        "testdata/server.key",
			ClientCAs:         "testdata/client2_selfsigned.pem",
			ClientAuth:        "RequireAndVerifyClientCert",
			ClientAllowedSans: []string{"test3"},
		},
		HTTPConfig: HTTPConfig{AnonymousPaths: anonymousProbePaths},
	}
	cfg, err := ConfigToTLSConfig(&c.TLSConfig)
	if err != nil {
		t.Fatal(err)
	}
	allowAnonymousPaths(cfg, c)

	if err := cfg.VerifyPeerCertificate(nil, nil); err != nil {
		t.Fatalf("no certificate should pass the handshake, got: %v", err)
	}

	for cert, wantErr := range map[string]bool{
		"client2_selfsigned": false, // SAN test3.
		"client_selfsigned":  true,  // No SAN.
	} {
		pair, err := tls.LoadX509KeyPair("testdata/"+cert+".pem", "testdata/"+cert+".key")
		if err != nil {
			t.Fatal(err)
		}
		err = cfg.VerifyPeerCertificate(pair.Certificate, [][]*x509.Certificate{})
		if (err != nil) != wantErr {
			t.Fatalf("%s: expected error: %v, got: %v", cert, wantErr, err)
		}
	}
}

// requestWithTLS builds a request as the HTTP server would hand it to the
// handler after a handshake with the given outcome.
func requestWithTLS(target string, state *tls.ConnectionState) *http.Request {
	r := httptest.NewRequest(http.MethodGet, target, nil)
	r.TLS = state
	return r
}

// TestAnonymousPathsHandler exercises the handler without a TLS handshake, so
// the request path and the connection state can be set to anything.
func TestAnonymousPathsHandler(t *testing.T) {
	chain := [][]*x509.Certificate{{{}}}
	cert := []*x509.Certificate{{}}

	var (
		noCert    = &tls.ConnectionState{}
		anyCert   = &tls.ConnectionState{PeerCertificates: cert}
		verified  = &tls.ConnectionState{PeerCertificates: cert, VerifiedChains: chain}
		withUsers = "basic_auth_users:\n  carol: $2y$10$qRTBuFoULoYNA7AQ/F3ck.trZBPyjV64.oA4ZsSBCIWvXuvQlQTuu\n"
		paths     = "http_server_config:\n  anonymous_paths: [/-/healthy, /-/ready, /metrics/, '/a b']\n"
	)
	// The handler reads client_auth_type only. The TLS fields do not need to
	// point at real files because the configuration is not turned into a
	// tls.Config here.
	tlsConfig := func(authType string) string {
		return "tls_server_config:\n  client_auth_type: " + authType + "\n"
	}

	for _, tc := range []struct {
		name   string
		config string
		target string
		state  *tls.ConnectionState
		user   string
		want   int
	}{
		// Exact matches are anonymous.
		{"probe, no cert", tlsConfig("RequireAndVerifyClientCert") + paths, "/-/healthy", noCert, "", 200},
		{"second probe, no cert", tlsConfig("RequireAndVerifyClientCert") + paths, "/-/ready", noCert, "", 200},
		{"probe, query string", tlsConfig("RequireAndVerifyClientCert") + paths, "/-/healthy?verbose=1", noCert, "", 200},
		{"probe, trailing slash entry", tlsConfig("RequireAndVerifyClientCert") + paths, "/metrics/", noCert, "", 200},
		{"probe, path with a space", tlsConfig("RequireAndVerifyClientCert") + paths, "/a%20b", noCert, "", 200},
		{"probe, no cert, basic auth on", tlsConfig("RequireAndVerifyClientCert") + paths + withUsers, "/-/ready", noCert, "", 200},

		// Everything else keeps the full policy.
		{"other path, no cert", tlsConfig("RequireAndVerifyClientCert") + paths, "/metrics", noCert, "", 403},
		{"other path, no TLS at all", tlsConfig("RequireAndVerifyClientCert") + paths, "/metrics", nil, "", 403},
		{"other path, unverified cert", tlsConfig("RequireAndVerifyClientCert") + paths, "/metrics", anyCert, "", 403},
		{"other path, verified cert", tlsConfig("RequireAndVerifyClientCert") + paths, "/metrics", verified, "", 200},
		{"root, no cert", tlsConfig("RequireAndVerifyClientCert") + paths, "/", noCert, "", 403},
		{"any cert policy, no cert", tlsConfig("RequireAnyClientCert") + paths, "/metrics", noCert, "", 403},
		{"any cert policy, unverified cert", tlsConfig("RequireAnyClientCert") + paths, "/metrics", anyCert, "", 200},
		{"legacy any cert policy, no cert", tlsConfig("RequireClientCert") + paths, "/metrics", noCert, "", 403},
		{"optional cert policy, no cert", tlsConfig("VerifyClientCertIfGiven") + paths, "/metrics", noCert, "", 200},
		{"request cert policy, no cert", tlsConfig("RequestClientCert") + paths, "/metrics", noCert, "", 200},

		// The handler enforces the policy even when anonymous_paths is not
		// set. A connection that was set up while the file still allowed
		// anonymous paths can outlive that setting.
		{"policy without paths, no cert", tlsConfig("RequireAndVerifyClientCert"), "/-/healthy", noCert, "", 403},
		{"policy without paths, verified cert", tlsConfig("RequireAndVerifyClientCert"), "/-/healthy", verified, "", 200},

		// Basic authentication is skipped for anonymous paths only. The client
		// certificate check comes first.
		{"basic auth, other path, no credentials", paths + withUsers, "/metrics", nil, "", 401},
		{"basic auth, other path, credentials", paths + withUsers, "/metrics", nil, "carol:carol123", 200},
		{"basic auth, other path, wrong credentials", paths + withUsers, "/metrics", nil, "carol:nope", 401},
		{"basic auth, probe, no credentials", paths + withUsers, "/-/healthy", nil, "", 200},
		{"basic auth, probe, wrong credentials", paths + withUsers, "/-/healthy", nil, "carol:nope", 200},
		{"basic auth and cert, no cert", tlsConfig("RequireAndVerifyClientCert") + paths + withUsers, "/metrics", noCert, "carol:carol123", 403},
		{"basic auth and cert, no credentials", tlsConfig("RequireAndVerifyClientCert") + paths + withUsers, "/metrics", verified, "", 401},
		{"basic auth and cert, both", tlsConfig("RequireAndVerifyClientCert") + paths + withUsers, "/metrics", verified, "carol:carol123", 200},

		// Anything but an exact match is not anonymous.
		{"prefix", tlsConfig("RequireAndVerifyClientCert") + paths, "/-/healthy/x", noCert, "", 403},
		{"trailing slash added", tlsConfig("RequireAndVerifyClientCert") + paths, "/-/healthy/", noCert, "", 403},
		{"trailing slash removed", tlsConfig("RequireAndVerifyClientCert") + paths, "/metrics", noCert, "", 403},
		{"shorter", tlsConfig("RequireAndVerifyClientCert") + paths, "/-/health", noCert, "", 403},
		{"parent", tlsConfig("RequireAndVerifyClientCert") + paths, "/-", noCert, "", 403},
		{"case differs", tlsConfig("RequireAndVerifyClientCert") + paths, "/-/Healthy", noCert, "", 403},
		{"traversal out of the probe", tlsConfig("RequireAndVerifyClientCert") + paths, "/-/healthy/../x", noCert, "", 403},
		{"traversal into the probe", tlsConfig("RequireAndVerifyClientCert") + paths, "/x/../-/healthy", noCert, "", 403},
		{"dot segment", tlsConfig("RequireAndVerifyClientCert") + paths, "/-/./healthy", noCert, "", 403},
		{"doubled slash", tlsConfig("RequireAndVerifyClientCert") + paths, "//-/healthy", noCert, "", 403},
		{"encoded dot segments", tlsConfig("RequireAndVerifyClientCert") + paths, "/-/healthy/%2e%2e/x", noCert, "", 403},
		{"encoded slash", tlsConfig("RequireAndVerifyClientCert") + paths, "/-%2Fhealthy", noCert, "", 403},
		{"encoded dash", tlsConfig("RequireAndVerifyClientCert") + paths, "/%2D/healthy", noCert, "", 403},
		{"basic auth, prefix", paths + withUsers, "/-/healthy/x", nil, "", 401},
		{"basic auth, traversal", paths + withUsers, "/-/healthy/../x", nil, "", 401},
		{"basic auth, encoded slash", paths + withUsers, "/-%2Fhealthy", nil, "", 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			configPath := filepath.Join(dir, "web-config.yml")
			if err := os.WriteFile(configPath, []byte(tc.config), 0o600); err != nil {
				t.Fatal(err)
			}

			reached := false
			h := &webHandler{
				tlsConfigPath: configPath,
				logger:        testlogger,
				cache:         newCache(),
				handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
					reached = true
				}),
			}

			r := requestWithTLS(tc.target, tc.state)
			if tc.user != "" {
				user, pass, _ := strings.Cut(tc.user, ":")
				r.SetBasicAuth(user, pass)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)

			if w.Code != tc.want {
				t.Fatalf("expected status %d, got %d", tc.want, w.Code)
			}
			if reached != (tc.want == 200) {
				t.Fatalf("expected the wrapped handler to be reached: %v, got: %v", tc.want == 200, reached)
			}
		})
	}
}

// TestAnonymousPathsConfigReload checks that the configuration is read on every
// request: adding or removing a path takes effect without a restart.
func TestAnonymousPathsConfigReload(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "web-config.yml")
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(configPath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	h := &webHandler{
		tlsConfigPath: configPath,
		logger:        testlogger,
		cache:         newCache(),
		handler:       http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
	}
	status := func() int {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, requestWithTLS("/-/healthy", &tls.ConnectionState{}))
		return w.Code
	}

	const policy = "tls_server_config:\n  client_auth_type: RequireAndVerifyClientCert\n"
	write(policy)
	if got := status(); got != http.StatusForbidden {
		t.Fatalf("without anonymous_paths: expected 403, got %d", got)
	}
	write(policy + "http_server_config:\n  anonymous_paths: [/-/healthy]\n")
	if got := status(); got != http.StatusOK {
		t.Fatalf("with anonymous_paths: expected 200, got %d", got)
	}
	write(policy + "http_server_config:\n  anonymous_paths: [/-/ready]\n")
	if got := status(); got != http.StatusForbidden {
		t.Fatalf("with another path: expected 403, got %d", got)
	}
	write(policy + "http_server_config:\n  anonymous_paths: [healthy]\n")
	if got := status(); got != http.StatusInternalServerError {
		t.Fatalf("with an invalid path: expected 500, got %d", got)
	}
}

// anonymousPathsMatrixConfig writes a configuration file for the end to end
// tests and returns its path.
func anonymousPathsMatrixConfig(t *testing.T, authType string, basicAuth bool) string {
	t.Helper()
	abs := func(name string) string {
		p, err := filepath.Abs(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	config := fmt.Sprintf(`tls_server_config:
  cert_file: %s
  key_file: %s
  client_auth_type: %s
  client_ca_file: %s
http_server_config:
  anonymous_paths:
    - /-/healthy
    - /-/ready
`, abs("server.crt"), abs("server.key"), authType, abs("client_selfsigned.pem"))
	if basicAuth {
		config += "basic_auth_users:\n  carol: $2y$10$qRTBuFoULoYNA7AQ/F3ck.trZBPyjV64.oA4ZsSBCIWvXuvQlQTuu\n"
	}
	path := filepath.Join(t.TempDir(), "web-config.yml")
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// serveForAnonymousPaths serves a handler that answers 200 on every path with
// the given web configuration and returns the base URL of the server.
func serveForAnonymousPaths(t *testing.T, configPath string) string {
	t.Helper()
	l, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte("served " + r.URL.Path))
		}),
	}
	t.Cleanup(func() { server.Close() })
	flags := &FlagConfig{
		WebListenAddresses: &[]string{l.Addr().String()},
		WebSystemdSocket:   new(false),
		WebConfigFile:      &configPath,
	}
	go Serve(l, server, flags, testlogger)
	return "https://localhost:" + fmt.Sprint(l.Addr().(*net.TCPAddr).Port)
}

// TestAnonymousPathsServer runs a real TLS server through every combination of
// client_auth_type, request path, client certificate and basic authentication,
// handshake included.
func TestAnonymousPathsServer(t *testing.T) {
	const (
		pass  = "carol:carol123"
		wrong = "carol:nope"
	)

	for _, authType := range []string{
		"RequireAndVerifyClientCert",
		"RequireAnyClientCert",
		"VerifyClientCertIfGiven",
	} {
		for _, basicAuth := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/basic=%v", authType, basicAuth), func(t *testing.T) {
				baseURL := serveForAnonymousPaths(t, anonymousPathsMatrixConfig(t, authType, basicAuth))

				creds := []string{""}
				if basicAuth {
					creds = []string{"", pass, wrong}
				}

				for _, cert := range []string{noClientCert, validClientCert, badClientCert} {
					client := getTLSClient(cert)
					t.Cleanup(client.CloseIdleConnections)

					for _, path := range []string{"/-/healthy", "/-/ready", "/", "/metrics", "/-/healthy/", "/-/healthy/../metrics"} {
						anonymous := path == "/-/healthy" || path == "/-/ready"

						for _, cred := range creds {
							// The status that the server should answer with, or
							// 0 if the handshake has to fail.
							want := http.StatusOK
							switch {
							case cert == badClientCert && authType != "RequireAnyClientCert":
								// The certificate is checked whenever it is sent,
								// whatever the path. RequireAnyClientCert does not
								// check it at all.
								want = 0
							case cert == noClientCert && authType != "VerifyClientCertIfGiven" && !anonymous:
								want = http.StatusForbidden
							case basicAuth && !anonymous && cred != pass:
								want = http.StatusUnauthorized
							}

							name := fmt.Sprintf("cert=%q/path=%s/creds=%q", cert, path, cred)
							t.Run(name, func(t *testing.T) {
								req, err := http.NewRequest(http.MethodGet, baseURL+path, nil)
								if err != nil {
									t.Fatal(err)
								}
								if cred != "" {
									user, p, _ := strings.Cut(cred, ":")
									req.SetBasicAuth(user, p)
								}
								resp, err := client.Do(req)
								if want == 0 {
									if err == nil {
										resp.Body.Close()
										t.Fatalf("expected the handshake to fail, got status %d", resp.StatusCode)
									}
									return
								}
								if err != nil {
									t.Fatal(err)
								}
								defer resp.Body.Close()
								if resp.StatusCode != want {
									t.Fatalf("expected status %d, got %d", want, resp.StatusCode)
								}
							})
						}
					}
				}
			})
		}
	}
}

// TestAnonymousPathsRoutedPath makes sure that a path listed in anonymous_paths
// cannot be used to reach a different handler through an encoded slash. The
// standard library multiplexer sees /-%2Fhealthy as one element and sends it to
// the catch-all handler at /.
func TestAnonymousPathsRoutedPath(t *testing.T) {
	configPath := anonymousPathsMatrixConfig(t, "RequireAndVerifyClientCert", false)

	l, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/-/healthy", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("healthy")) })
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("secret")) })
	server := &http.Server{Handler: mux}
	t.Cleanup(func() { server.Close() })
	flags := &FlagConfig{
		WebListenAddresses: &[]string{l.Addr().String()},
		WebSystemdSocket:   new(false),
		WebConfigFile:      &configPath,
	}
	go Serve(l, server, flags, testlogger)

	client := getTLSClient(noClientCert)
	t.Cleanup(client.CloseIdleConnections)
	base := "https://localhost:" + fmt.Sprint(l.Addr().(*net.TCPAddr).Port)

	for path, want := range map[string]int{
		"/-/healthy":    http.StatusOK,
		"/-%2Fhealthy":  http.StatusForbidden,
		"/-/healthy/x":  http.StatusForbidden,
		"/secret":       http.StatusForbidden,
		"/-/healthy/..": http.StatusForbidden,
	} {
		resp, err := client.Get(base + path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%s: expected status %d, got %d", path, want, resp.StatusCode)
		}
	}
}

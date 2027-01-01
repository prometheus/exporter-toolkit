// Copyright The Prometheus Authors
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

package bootstrap

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alecthomas/kingpin/v2"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/promslog"

	"github.com/prometheus/exporter-toolkit/web"
)

func TestParseRejectsNegativeMaxRequests(t *testing.T) {
	tk, err := New("test_exporter", Config{
		App:            kingpin.New("test", ""),
		DefaultAddress: ":9100",
		Logger:         promslog.NewNopLogger(),
		MetricsHandler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
	})
	if err != nil {
		t.Fatalf("expected no error, got %s", err)
	}

	err = tk.parse([]string{"--web.max-requests=-1", "--web.listen-address=:9100"})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestResolveMetricsHandlerRejectsMultipleSources(t *testing.T) {
	tk, err := New("test_exporter", Config{
		App:            kingpin.New("test", ""),
		DefaultAddress: ":9100",
		Logger:         promslog.NewNopLogger(),
		MetricsHandler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
		MetricsHandlerFactory: func(*Bootstrap) (http.Handler, error) {
			return http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), nil
		},
	})
	if err != nil {
		t.Fatalf("expected no error, got %s", err)
	}

	if err := tk.parse([]string{"--web.listen-address=:9100"}); err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if _, err := tk.resolveMetricsHandler(); !errors.Is(err, errMultipleMetricsSource) {
		t.Fatalf("unexpected error: got %v, want %v", err, errMultipleMetricsSource)
	}
}

func TestResolveMetricsHandlerFactoryReceivesParsedBootstrap(t *testing.T) {
	var got Bootstrap
	tk, err := New("test_exporter", Config{
		App:            kingpin.New("test", ""),
		DefaultAddress: ":9100",
		Logger:         promslog.NewNopLogger(),
		MetricsHandlerFactory: func(b *Bootstrap) (http.Handler, error) {
			got = *b
			return http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), nil
		},
	})
	if err != nil {
		t.Fatalf("expected no error, got %s", err)
	}

	if err := tk.parse([]string{"--web.max-requests=7", "--web.disable-exporter-metrics", "--web.listen-address=:9100"}); err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if _, err := tk.resolveMetricsHandler(); err != nil {
		t.Fatalf("unexpected handler resolution error: %v", err)
	}
	if got.MaxRequests != 7 {
		t.Fatalf("unexpected max requests: got %d, want 7", got.MaxRequests)
	}
	if !*tk.disableExporterMetrics {
		t.Fatal("expected disable exporter metrics to be true")
	}
	if got.MetricsPath != "/metrics" {
		t.Fatalf("unexpected metrics path: got %q, want %q", got.MetricsPath, "/metrics")
	}
}

func TestNewUsesProvidedRegistry(t *testing.T) {
	reg := prometheus.NewRegistry()
	var got *prometheus.Registry
	tk, err := New("test_exporter", Config{
		App:            kingpin.New("test", ""),
		DefaultAddress: ":9100",
		Logger:         promslog.NewNopLogger(),
		Registry:       reg,
		MetricsHandlerFactory: func(b *Bootstrap) (http.Handler, error) {
			got = b.Registry
			return http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), nil
		},
	})
	if err != nil {
		t.Fatalf("expected no error, got %s", err)
	}

	if tk.Registry != reg {
		t.Fatalf("unexpected runner registry: got %p, want provided registry %p", tk.Registry, reg)
	}
	if err := tk.parse([]string{"--web.listen-address=:9100"}); err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if _, err := tk.resolveMetricsHandler(); err != nil {
		t.Fatalf("unexpected handler resolution error: %v", err)
	}
	if got != reg {
		t.Fatalf("unexpected bootstrap registry: got %p, want provided registry %p", got, reg)
	}
}

func TestNewServerRegistersMetricsAndLandingPage(t *testing.T) {
	tk, err := New("test_exporter", Config{
		App:            kingpin.New("test", ""),
		Description:    "test description",
		DefaultAddress: ":9100",
		LandingConfig: web.LandingConfig{
			Links: []web.LandingLinks{
				{
					Address: "http://preconfig",
					Text:    "preconfig",
				},
			},
		},
		Logger: promslog.NewNopLogger(),
		MetricsHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("metrics body"))
		}),
	},
		WithLandingLink("http://example.com", "Example"),
	)
	if err != nil {
		t.Fatalf("expected no error, got %s", err)
	}

	if err := tk.parse([]string{"--web.listen-address=:9100"}); err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	handler, err := tk.resolveMetricsHandler()
	if err != nil {
		t.Fatalf("unexpected handler resolution error: %v", err)
	}
	server, err := tk.newServer(handler)
	if err != nil {
		t.Fatalf("unexpected server creation error: %v", err)
	}

	metricsReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	metricsRec := httptest.NewRecorder()
	server.Handler.ServeHTTP(metricsRec, metricsReq)
	if metricsRec.Code != http.StatusOK {
		t.Fatalf("unexpected metrics status: got %d, want %d", metricsRec.Code, http.StatusOK)
	}
	if body := metricsRec.Body.String(); body != "metrics body" {
		t.Fatalf("unexpected metrics body: got %q", body)
	}

	landingReq := httptest.NewRequest(http.MethodGet, "/", nil)
	landingRec := httptest.NewRecorder()
	server.Handler.ServeHTTP(landingRec, landingReq)
	if landingRec.Code != http.StatusOK {
		t.Fatalf("unexpected landing status: got %d, want %d", landingRec.Code, http.StatusOK)
	}
	body := landingRec.Body.String()
	if body == "" || !strings.Contains(body, "test description") {
		t.Fatalf("unexpected landing body: %q", body)
	}
	containsLinks := []string{
		"Example",
		"Healthy",
		"Metrics",
		"preconfig",
		"Ready",
	}
	for _, link := range containsLinks {
		if !strings.Contains(body, `">`+link+`</a>`) {
			t.Fatalf("landing body missing example link %s: %q", link, body)
		}
	}
}

func TestNewServerRegistersFactoryRoutes(t *testing.T) {
	tk, err := New("test_exporter", Config{
		App:            kingpin.New("test", ""),
		DefaultAddress: ":9100",
		Logger:         promslog.NewNopLogger(),
		MetricsHandlerFactory: func(b *Bootstrap) (http.Handler, error) {
			b.HandleFunc("/probe", func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("probe body"))
			})
			return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("metrics body"))
			}), nil
		},
	})
	if err != nil {
		t.Fatalf("expected no error, got %s", err)
	}

	if err := tk.parse([]string{"--web.listen-address=:9100"}); err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	handler, err := tk.resolveMetricsHandler()
	if err != nil {
		t.Fatalf("unexpected handler resolution error: %v", err)
	}
	server, err := tk.newServer(handler)
	if err != nil {
		t.Fatalf("unexpected server creation error: %v", err)
	}

	rec := httptest.NewRecorder()
	server.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/probe", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected probe status: got %d, want %d", rec.Code, http.StatusOK)
	}
	if body := rec.Body.String(); body != "probe body" {
		t.Fatalf("unexpected probe body: got %q", body)
	}
}

func TestNewServerAllowsRootRouteOverride(t *testing.T) {
	tk, err := New("test_exporter", Config{
		App:            kingpin.New("test", ""),
		DefaultAddress: ":9100",
		Logger:         promslog.NewNopLogger(),
		MetricsHandlerFactory: func(b *Bootstrap) (http.Handler, error) {
			b.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("custom root"))
			})
			return http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), nil
		},
	})
	if err != nil {
		t.Fatalf("expected no error, got %s", err)
	}

	if err := tk.parse([]string{"--web.listen-address=:9100"}); err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	handler, err := tk.resolveMetricsHandler()
	if err != nil {
		t.Fatalf("unexpected handler resolution error: %v", err)
	}
	server, err := tk.newServer(handler)
	if err != nil {
		t.Fatalf("unexpected server creation error: %v", err)
	}

	rec := httptest.NewRecorder()
	server.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected root status: got %d, want %d", rec.Code, http.StatusOK)
	}
	if body := rec.Body.String(); body != "custom root" {
		t.Fatalf("unexpected root body: got %q, want the caller's override to take precedence over the landing page", body)
	}
}

// TestNewServerReadHeaderTimeout checks newServer maps Config.ReadHeaderTimeout
// onto the server, defaulting to one minute when unset.
func TestNewServerReadHeaderTimeout(t *testing.T) {
	for _, tc := range []struct {
		name       string
		configured time.Duration
		want       time.Duration
	}{
		{name: "unset defaults", configured: 0, want: defaultReadHeaderTimeout},
		{name: "explicit default", configured: time.Minute, want: time.Minute},
		{name: "sub-second value", configured: 250 * time.Millisecond, want: 250 * time.Millisecond},
		{name: "smallest positive value", configured: time.Nanosecond, want: time.Nanosecond},
		{name: "large value", configured: time.Hour, want: time.Hour},
		{name: "negative defaults", configured: -1, want: defaultReadHeaderTimeout},
		{name: "large negative defaults", configured: -time.Hour, want: defaultReadHeaderTimeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tk, err := New("test_exporter", Config{
				App:               kingpin.New("test", ""),
				DefaultAddress:    ":9100",
				Logger:            promslog.NewNopLogger(),
				ReadHeaderTimeout: tc.configured,
				MetricsHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusOK)
				}),
			})
			if err != nil {
				t.Fatalf("expected no error, got %s", err)
			}
			if err := tk.parse([]string{"--web.listen-address=:0"}); err != nil {
				t.Fatalf("unexpected parse error: %v", err)
			}
			handler, err := tk.resolveMetricsHandler()
			if err != nil {
				t.Fatalf("unexpected handler resolution error: %v", err)
			}
			server, err := tk.newServer(handler)
			if err != nil {
				t.Fatalf("unexpected server creation error: %v", err)
			}
			if server.ReadHeaderTimeout != tc.want {
				t.Fatalf("unexpected ReadHeaderTimeout: got %v, want %v", server.ReadHeaderTimeout, tc.want)
			}
		})
	}
}

// TestNewServerReadHeaderTimeoutClosesStalledConnection checks the timeout is
// effective end-to-end: a connection with incomplete headers is closed while a
// well-formed request succeeds.
func TestNewServerReadHeaderTimeoutClosesStalledConnection(t *testing.T) {
	const readHeaderTimeout = 250 * time.Millisecond

	tk, err := New("test_exporter", Config{
		App:               kingpin.New("test", ""),
		Description:       "test description",
		DefaultAddress:    ":9100",
		Logger:            promslog.NewNopLogger(),
		ReadHeaderTimeout: readHeaderTimeout,
		MetricsHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
	})
	if err != nil {
		t.Fatalf("expected no error, got %s", err)
	}
	if err := tk.parse([]string{"--web.listen-address=:0"}); err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	handler, err := tk.resolveMetricsHandler()
	if err != nil {
		t.Fatalf("unexpected handler resolution error: %v", err)
	}
	server, err := tk.newServer(handler)
	if err != nil {
		t.Fatalf("unexpected server creation error: %v", err)
	}
	if server.ReadHeaderTimeout != readHeaderTimeout {
		t.Fatalf("unexpected ReadHeaderTimeout: got %v, want %v", server.ReadHeaderTimeout, readHeaderTimeout)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() { _ = server.Serve(ln) }()
	t.Cleanup(func() { _ = server.Close() })

	// A well-formed request still succeeds.
	resp, err := http.Get("http://" + ln.Addr().String() + "/metrics")
	if err != nil {
		t.Fatalf("well-formed request failed: %v", err)
	}
	_ = resp.Body.Close()

	// Start request headers but never terminate them (no final CRLF).
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.Write([]byte("GET /metrics HTTP/1.1\r\nHost: localhost\r\n")); err != nil {
		t.Fatalf("write partial request: %v", err)
	}

	// Read in a goroutine so the test never hangs if the server keeps it open.
	done := make(chan struct{})
	go func() {
		_, _ = conn.Read(make([]byte, 1)) // unblocks on server-side close
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not close the stalled connection within 5s; ReadHeaderTimeout not effective")
	}
}

// TestNewServerHealthEndpoints checks the probes answer without touching the
// metrics handler.
func TestNewServerHealthEndpoints(t *testing.T) {
	server := runnerForFactory(t, func(*Bootstrap) (http.Handler, error) {
		return http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Error("metrics handler must not be called by a probe")
		}), nil
	})

	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/-/healthy", http.StatusOK},
		{http.MethodHead, "/-/healthy", http.StatusOK},
		{http.MethodGet, "/-/ready", http.StatusOK},
	} {
		rec := httptest.NewRecorder()
		server.Handler.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != tc.want {
			t.Errorf("%s %s: got %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
	}
}

// TestNewServerRejectsReservedRoutes checks a caller route can not take a route
// bootstrap serves itself.
func TestNewServerRejectsReservedRoutes(t *testing.T) {
	for _, pattern := range []string{"/metrics", healthyPattern, readyPattern} {
		tk, err := New("test_exporter", Config{
			App:            kingpin.New("test", ""),
			DefaultAddress: ":9100",
			Logger:         promslog.NewNopLogger(),
			MetricsHandlerFactory: func(b *Bootstrap) (http.Handler, error) {
				b.HandleFunc(pattern, func(http.ResponseWriter, *http.Request) {})
				return http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), nil
			},
		})
		if err != nil {
			t.Fatalf("expected no error, got %s", err)
		}
		if err := tk.parse(nil); err != nil {
			t.Fatalf("unexpected parse error: %v", err)
		}
		handler, err := tk.resolveMetricsHandler()
		if err != nil {
			t.Fatalf("unexpected handler resolution error: %v", err)
		}
		if _, err := tk.newServer(handler); !errors.Is(err, errReservedPath) {
			t.Errorf("%s: unexpected error: got %v, want %v", pattern, err, errReservedPath)
		}
	}
}

// TestNewServerPprof checks the profiling endpoints and the landing page links
// to them are served by default and removed by --no-web.enable-pprof.
func TestNewServerPprof(t *testing.T) {
	factory := func(*Bootstrap) (http.Handler, error) {
		return http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), nil
	}
	for _, tc := range []struct {
		name      string
		args      []string
		want      int
		wantLinks bool
	}{
		{"enabled by default", nil, http.StatusOK, true},
		{"disabled", []string{"--no-web.enable-pprof"}, http.StatusNotFound, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := runnerForFactory(t, factory, tc.args...)
			for _, path := range []string{"/debug/pprof/", "/debug/pprof/cmdline"} {
				rec := httptest.NewRecorder()
				server.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
				if rec.Code != tc.want {
					t.Errorf("GET %s: got %d, want %d", path, rec.Code, tc.want)
				}
			}
			rec := httptest.NewRecorder()
			server.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
			if rec.Code != http.StatusOK {
				t.Errorf("GET /: got %d, want %d", rec.Code, http.StatusOK)
			}
			if got := strings.Contains(rec.Body.String(), "debug/pprof/"); got != tc.wantLinks {
				t.Errorf("GET /: landing page links to /debug/pprof/: got %t, want %t", got, tc.wantLinks)
			}
		})
	}
}

// TestNewServerPprofWithoutLandingPage checks that profiling endpoints are
// still registered when the default landing page is omitted, either because
// --web.telemetry-path is "/" or because the caller overrides "/".
func TestNewServerPprofWithoutLandingPage(t *testing.T) {
	metricsFactory := func(*Bootstrap) (http.Handler, error) {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte("metrics body"))
		}), nil
	}
	rootOverrideFactory := func(b *Bootstrap) (http.Handler, error) {
		b.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte("custom root"))
		})
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("metrics body"))
		}), nil
	}

	for _, tc := range []struct {
		name         string
		factory      MetricsHandlerFactory
		args         []string
		wantRootBody string
		wantPprof    int
	}{
		{
			name:         "metrics at root with pprof enabled",
			factory:      metricsFactory,
			args:         []string{"--web.telemetry-path=/"},
			wantRootBody: "metrics body",
			wantPprof:    http.StatusOK,
		},
		{
			name:         "metrics at root with pprof disabled",
			factory:      metricsFactory,
			args:         []string{"--web.telemetry-path=/", "--no-web.enable-pprof"},
			wantRootBody: "metrics body",
			wantPprof:    http.StatusNotFound,
		},
		{
			name:         "root override with pprof enabled",
			factory:      rootOverrideFactory,
			args:         nil,
			wantRootBody: "custom root",
			wantPprof:    http.StatusOK,
		},
		{
			name:         "root override with pprof disabled",
			factory:      rootOverrideFactory,
			args:         []string{"--no-web.enable-pprof"},
			wantRootBody: "custom root",
			wantPprof:    http.StatusNotFound,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := runnerForFactory(t, tc.factory, tc.args...)

			rec := httptest.NewRecorder()
			server.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("GET /: got %d, want %d", rec.Code, http.StatusOK)
			}
			if got := rec.Body.String(); got != tc.wantRootBody {
				t.Fatalf("GET /: got body %q, want %q", got, tc.wantRootBody)
			}

			for _, path := range []string{"/debug/pprof/", "/debug/pprof/cmdline", "/debug/pprof/symbol"} {
				rec := httptest.NewRecorder()
				server.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
				if rec.Code != tc.wantPprof {
					t.Errorf("GET %s: got %d, want %d", path, rec.Code, tc.wantPprof)
				}
			}
		})
	}
}

// TestNewServerCallerPprof checks that callers which override "/" can keep
// serving pprof themselves, as they had to before it was always registered,
// without suppressing the built-in endpoints that do not conflict.
func TestNewServerCallerPprof(t *testing.T) {
	for _, tc := range []struct {
		pattern       string
		wantOwnPath   string
		wantBuiltin   []string
		wantNotServed string
	}{
		{
			pattern:       "/debug/pprof/heap",
			wantOwnPath:   "/debug/pprof/heap",
			wantBuiltin:   []string{"/debug/pprof/cmdline", "/debug/pprof/symbol"},
			wantNotServed: "/debug/pprof/",
		},
		{
			pattern:       "/debug/pprof/cmdline",
			wantOwnPath:   "/debug/pprof/cmdline",
			wantBuiltin:   []string{"/debug/pprof/symbol"},
			wantNotServed: "/debug/pprof/",
		},
		{
			pattern:     "GET /debug/pprof/heap",
			wantOwnPath: "/debug/pprof/heap",
			wantBuiltin: []string{"/debug/pprof/", "/debug/pprof/cmdline", "/debug/pprof/symbol"},
		},
		{
			pattern:     "GET /debug/pprof/cmdline",
			wantOwnPath: "/debug/pprof/cmdline",
			wantBuiltin: []string{"/debug/pprof/", "/debug/pprof/symbol"},
		},
		{
			pattern:     "GET /debug/pprof/",
			wantOwnPath: "/debug/pprof/",
			wantBuiltin: []string{"/debug/pprof/cmdline", "/debug/pprof/symbol"},
		},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			server := runnerForFactory(t, func(b *Bootstrap) (http.Handler, error) {
				b.HandleFunc("/", http.NotFound)
				b.HandleFunc(tc.pattern, func(w http.ResponseWriter, _ *http.Request) {
					_, _ = w.Write([]byte("caller pprof"))
				})
				return http.NotFoundHandler(), nil
			})

			rec := httptest.NewRecorder()
			server.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.wantOwnPath, nil))
			if got := rec.Body.String(); got != "caller pprof" {
				t.Errorf("GET %s: got body %q, want %q", tc.wantOwnPath, got, "caller pprof")
			}

			for _, path := range tc.wantBuiltin {
				rec := httptest.NewRecorder()
				server.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
				if rec.Code != http.StatusOK {
					t.Errorf("GET %s: got %d, want %d", path, rec.Code, http.StatusOK)
				}
				if got := rec.Body.String(); got == "caller pprof" {
					t.Errorf("GET %s: got caller handler, want built-in pprof handler", path)
				}
			}

			if tc.wantNotServed != "" {
				rec := httptest.NewRecorder()
				server.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.wantNotServed, nil))
				if rec.Code != http.StatusNotFound {
					t.Errorf("GET %s: got %d, want %d", tc.wantNotServed, rec.Code, http.StatusNotFound)
				}
			}
		})
	}
}

// TestInvalidExporterNames checks to make sure invalid or missing exporter names are not passed.
func TestInvalidExporterNames(t *testing.T) {
	_, err := New("", Config{})
	if !errors.Is(err, ErrInvalidName) {
		t.Fatalf("expected ErrInvalidName, got %s", err)
	}
	_, err = New(" ", Config{})
	if !errors.Is(err, ErrInvalidName) {
		t.Fatalf("expected ErrInvalidName, got %s", err)
	}
	_, err = New("💩", Config{})
	if !errors.Is(err, ErrInvalidName) {
		t.Fatalf("expected ErrInvalidName, got %s", err)
	}
	_, err = New("valid_slug", Config{Name: "💩"})
	if !errors.Is(err, ErrInvalidName) {
		t.Fatalf("expected ErrInvalidName, got %s", err)
	}
}

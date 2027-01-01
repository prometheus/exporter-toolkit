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

// Package bootstrap provides a small bootstrap layer for exporters that want the
// common exporter-toolkit web flags, logging setup, landing page wiring, and
// listener startup behavior.
package bootstrap

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/pprof"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/alecthomas/kingpin/v2"
	"github.com/prometheus/client_golang/prometheus"
	promcollectors "github.com/prometheus/client_golang/prometheus/collectors"
	versioncollector "github.com/prometheus/client_golang/prometheus/collectors/version"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/prometheus/common/model"
	"github.com/prometheus/common/promslog"
	promslogflag "github.com/prometheus/common/promslog/flag"
	"github.com/prometheus/common/version"
	"golang.org/x/time/rate"

	"github.com/prometheus/exporter-toolkit/web"
	"github.com/prometheus/exporter-toolkit/web/kingpinflag"
)

var (
	// errNoMetricsHandler is returned when no metrics handler source was configured.
	errNoMetricsHandler = errors.New("missing metrics handler")
	// errMultipleMetricsSource is returned when both a static handler and a
	// handler factory were configured.
	errMultipleMetricsSource = errors.New("only one metrics handler source may be configured")
	// errEmptyMetricsPath is returned when the configured metrics path is empty.
	errEmptyMetricsPath = errors.New("metrics path must not be empty")
	// errNegativeMaxRequests is returned when max requests is configured below zero.
	errNegativeMaxRequests = errors.New("web max requests must be greater than or equal to zero")
	// errReservedPath is returned when a caller-registered route conflicts
	// with a route bootstrap serves itself. The root path may be overridden
	// by a caller-registered route, but the reserved routes may not.
	errReservedPath = errors.New("route pattern is reserved")

	// ErrInvalidName is returned if the exporter is declared with no name slug (i.e. example_exporter).
	// The name must match Prometheus common LegacyValidation schema.
	ErrInvalidName = errors.New("exporter name slug missing or invalid")
)

// Liveness and readiness probes. They answer OK whenever the server is up,
// since exporters fetch data at scrape time and have no state to load.
const (
	healthyPattern = "GET /-/healthy"
	readyPattern   = "GET /-/ready"
)

// defaultReadHeaderTimeout applies when Config.ReadHeaderTimeout is left unset.
const defaultReadHeaderTimeout = time.Minute

// MetricsHandlerFactory builds an exporter-specific metrics handler after the
// common toolkit flags have been parsed.
type MetricsHandlerFactory func(*Bootstrap) (http.Handler, error)

// Bootstrap captures parsed startup options that handler factories can use to
// construct exporter-specific HTTP handlers after CLI parsing.
type Bootstrap struct {
	// Registry is the Prometheus metrics registry for the exporter.
	Registry *prometheus.Registry
	// Logger is the configured logger for the exporter process.
	Logger *slog.Logger
	// MetricsPath is the parsed value of --web.telemetry-path.
	MetricsPath string
	// FlagConfig contains the parsed exporter-toolkit web flags.
	FlagConfig *web.FlagConfig
	// DisableExporterMetrics is the parsed value of --web.disable-exporter-metrics.
	//
	// Deprecated: This is no loger exported. Handling of this flag is now internal
	// to the bootstrap.
	DisableExporterMetrics bool
	// MaxRequests is the parsed value of --web.max-requests.
	MaxRequests int

	routes []route
}

// maxRequestsLogInterval is the shortest gap between two lines reporting
// rejected requests, so that a saturated endpoint cannot flood the log.
const maxRequestsLogInterval = time.Minute

// MaxRequestsHandler bounds h by --web.max-requests, the same as the metrics
// endpoint. Wrap a route in it before passing it to Handle or HandleFunc to
// opt that route into the bound too; routes that don't wrap themselves stay
// unbounded, which is right for health and readiness checks.
func (b *Bootstrap) MaxRequestsHandler(h http.Handler) http.Handler {
	return maxRequestsHandler(h, b.MaxRequests, b.Logger)
}

// maxRequestsHandler bounds how many requests h serves at once, answering
// the rest with 503 instead of queuing them. A limit of zero or less
// disables the bound and h is returned unchanged.
func maxRequestsHandler(h http.Handler, limit int, logger *slog.Logger) http.Handler {
	if limit <= 0 {
		return h
	}
	inFlight := make(chan struct{}, limit)
	logLimiter := rate.NewLimiter(rate.Every(maxRequestsLogInterval), 1)
	var dropped atomic.Int64
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case inFlight <- struct{}{}:
			defer func() { <-inFlight }()
			h.ServeHTTP(w, r)
		default:
			dropped.Add(1)
			// Batch dropped counts between log lines rather than logging every one.
			if logger != nil && logLimiter.Allow() {
				logger.Warn("Requests rejected, limit of concurrent requests reached",
					"limit", limit, "dropped", dropped.Swap(0))
			}
			http.Error(w, fmt.Sprintf("Limit of concurrent requests reached (%d), try again later.", limit), http.StatusServiceUnavailable)
		}
	})
}

// route is an additional handler registered next to the metrics endpoint.
type route struct {
	pattern string
	handler http.Handler
}

// Handle registers an additional handler on the exporter mux. Handlers
// registered from a MetricsHandlerFactory are served alongside the metrics
// endpoint and the landing page. The metrics path, GET /-/healthy and
// GET /-/ready are reserved. Wrap handler in Bootstrap.MaxRequestsHandler
// to bound it by --web.max-requests.
func (b *Bootstrap) Handle(pattern string, handler http.Handler) {
	b.routes = append(b.routes, route{pattern: pattern, handler: handler})
}

// HandleFunc registers an additional handler function on the exporter mux.
func (b *Bootstrap) HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request)) {
	b.Handle(pattern, http.HandlerFunc(handler))
}

// Config defines the generic exporter bootstrap inputs.
type Config struct {
	// App is the Kingpin application to register flags on. When nil,
	// kingpin.CommandLine is used.
	App *kingpin.Application
	// Name is the exporter name used for version output and startup logging.
	//
	// Deprecated: This is now handled by `New("exporter_name", ...)`.
	Name string
	// Description is used as the default landing page description.
	Description string
	// DefaultAddress is the default value for --web.listen-address.
	DefaultAddress string
	// Registry is the Prometheus metrics registry for the exporter. When nil the
	// toolkit will create a new empty registry.
	Registry *prometheus.Registry
	// Logger is the logger to use. When nil, toolkit configures promslog flags
	// and builds a logger during Parse.
	Logger *slog.Logger
	// LandingConfig customizes the generated landing page.
	LandingConfig web.LandingConfig
	// MetricsHandler is the static handler to register at the metrics path.
	MetricsHandler http.Handler
	// MetricsHandlerFactory builds the metrics handler after flags are parsed.
	MetricsHandlerFactory MetricsHandlerFactory
	// ReadHeaderTimeout bounds request-header reads, mitigating Slowloris
	// (gosec G112). Non-positive values select the one-minute default.
	ReadHeaderTimeout time.Duration
}

// Runner manages generic exporter startup around flag parsing, landing page
// setup, and web listener bootstrapping.
type Runner struct {
	name      string
	app       *kingpin.Application
	logConfig *promslog.Config
	provided  Config

	metricsPath            *string
	disableExporterMetrics *bool
	maxRequests            *int
	enablePprof            *bool

	// Registry is the Prometheus metrics registry for the exporter.
	Registry *prometheus.Registry
	// Logger is the resolved logger after parsing configuration.
	Logger *slog.Logger
	// MetricsPath is the parsed value of --web.telemetry-path.
	MetricsPath string
	// FlagConfig contains the parsed exporter-toolkit web flags.
	FlagConfig *web.FlagConfig
	// DisableExporterMetrics is the parsed value of --web.disable-exporter-metrics.
	//
	// Deprecated: This is no loger exported. Handling of this flag is now internal
	// to the bootstrap.
	DisableExporterMetrics bool
	// MaxRequests is the parsed value of --web.max-requests.
	MaxRequests int
	// EnablePprof is the parsed value of --web.enable-pprof.
	EnablePprof bool
	// LandingConfig is the resolved landing page configuration.
	LandingConfig web.LandingConfig
	// MetricsHandler is the configured static metrics handler.
	MetricsHandler http.Handler
	// MetricsHandlerFactory is the configured deferred metrics handler builder.
	MetricsHandlerFactory MetricsHandlerFactory

	bootstrap *Bootstrap

	landingLinks []web.LandingLinks
}

// RunnerOption provides a functional option for Runner.
type RunnerOption func(*Runner)

// addFlags adds the common exporter web flags to a Kingpin application.
func addFlags(a *kingpin.Application, defaultAddress string) *web.FlagConfig {
	return kingpinflag.AddFlags(a, defaultAddress)
}

// New creates a generic exporter bootstrap instance.
//
// It takes a new bootstrap.Config as well as a number of options functions.
func New(name string, c Config, options ...RunnerOption) (*Runner, error) {
	app := c.App
	if app == nil {
		app = kingpin.CommandLine
	}

	t := &Runner{
		name:                  name,
		app:                   app,
		provided:              c,
		Logger:                c.Logger,
		LandingConfig:         c.LandingConfig,
		MetricsHandler:        c.MetricsHandler,
		MetricsHandlerFactory: c.MetricsHandlerFactory,
		FlagConfig:            addFlags(app, c.DefaultAddress),
		metricsPath: app.Flag(
			"web.telemetry-path",
			"Path under which to expose metrics.",
		).Default("/metrics").String(),
		disableExporterMetrics: app.Flag(
			"web.disable-exporter-metrics",
			"Exclude metrics about the exporter itself (promhttp_*, process_*, go_*).",
		).Bool(),
		maxRequests: app.Flag(
			"web.max-requests",
			"Maximum number of requests served in parallel. Further requests are answered with 503 until one completes. Use 0 to disable.",
		).Default("40").Int(),
		enablePprof: app.Flag(
			"web.enable-pprof",
			"Enable Go profiling under /debug/pprof/.",
		).Default("true").Bool(),
	}

	t.Registry = c.Registry
	if t.Registry == nil {
		t.Registry = prometheus.NewRegistry()
	}

	if c.Logger == nil {
		t.logConfig = &promslog.Config{}
		promslogflag.AddFlags(app, t.logConfig)
	}

	if c.Name != "" {
		t.name = c.Name
	}

	app.HelpFlag.Short('h')

	for _, o := range options {
		o(t)
	}

	if !model.LegacyValidation.IsValidMetricName(t.name) {
		return nil, ErrInvalidName
	}

	t.Registry.MustRegister(versioncollector.NewCollector(t.name))
	app.Version(version.Print(t.name))

	return t, nil
}

// WithLandingLink allows adding additional links to the landing page.
func WithLandingLink(address, text string) RunnerOption {
	return func(s *Runner) {
		s.landingLinks = append(s.landingLinks, web.LandingLinks{Address: address, Text: text})
	}
}

// parse parses the provided arguments and resolves the derived bootstrap state.
func (t *Runner) parse(args []string) error {
	if _, err := t.app.Parse(args); err != nil {
		return err
	}
	if *t.metricsPath == "" {
		return errEmptyMetricsPath
	}
	if *t.maxRequests < 0 {
		return errNegativeMaxRequests
	}
	if t.Logger == nil {
		t.Logger = promslog.New(t.logConfig)
	}

	t.MetricsPath = *t.metricsPath
	t.MaxRequests = *t.maxRequests
	t.EnablePprof = *t.enablePprof
	t.LandingConfig = t.defaultLandingConfig()
	return nil
}

// Run parses os.Args and starts serving the configured exporter endpoints.
func (t *Runner) Run() error {
	return t.runWithArgs(os.Args[1:])
}

// runWithArgs parses the provided args and starts the exporter HTTP server.
func (t *Runner) runWithArgs(args []string) error {
	if err := t.parse(args); err != nil {
		return err
	}
	handler, err := t.resolveMetricsHandler()
	if err != nil {
		return err
	}
	if !*t.disableExporterMetrics {
		t.Logger.Debug("Enabling exporter metrics")
		t.Registry.MustRegister(
			promcollectors.NewProcessCollector(promcollectors.ProcessCollectorOpts{}),
			promcollectors.NewGoCollector(),
		)
		handler = promhttp.InstrumentMetricHandler(t.Registry, handler)
	}
	server, err := t.newServer(handler)
	if err != nil {
		return err
	}
	t.Logger.Info("Starting "+t.name, "version", version.Info())
	t.Logger.Info("Build context", "build_context", version.BuildContext())
	return web.ListenAndServe(server, t.FlagConfig, t.Logger)
}

func (t *Runner) resolveMetricsHandler() (http.Handler, error) {
	sources := 0
	if t.MetricsHandler != nil {
		sources++
	}
	if t.MetricsHandlerFactory != nil {
		sources++
	}
	if sources == 0 {
		return nil, errNoMetricsHandler
	}
	if sources > 1 {
		return nil, errMultipleMetricsSource
	}
	if t.MetricsHandlerFactory != nil {
		t.bootstrap = &Bootstrap{
			Registry:    t.Registry,
			Logger:      t.Logger,
			MetricsPath: t.MetricsPath,
			FlagConfig:  t.FlagConfig,
			MaxRequests: t.MaxRequests,
		}
		return t.MetricsHandlerFactory(t.bootstrap)
	}
	return t.MetricsHandler, nil
}

func (t *Runner) newServer(metricsHandler http.Handler) (*http.Server, error) {
	mux := http.NewServeMux()
	metricsPath := t.MetricsPath
	mux.Handle(metricsPath, maxRequestsHandler(metricsHandler, t.MaxRequests, t.Logger))

	reserved := []string{metricsPath, healthyPattern, readyPattern}
	rootOverridden := false
	callerPaths := map[string]bool{}
	if t.bootstrap != nil {
		for _, r := range t.bootstrap.routes {
			if slices.Contains(reserved, r.pattern) {
				return nil, fmt.Errorf("%w: %q", errReservedPath, r.pattern)
			}
			if r.pattern == "/" {
				rootOverridden = true
			}
			callerPaths[patternPath(r.pattern)] = true
			mux.Handle(r.pattern, r.handler)
		}
	}

	mux.HandleFunc(healthyPattern, okHandler)
	mux.HandleFunc(readyPattern, okHandler)

	landingPageEnabled := metricsPath != "/" && !rootOverridden
	if landingPageEnabled {
		landingConfig := t.LandingConfig
		if !t.EnablePprof {
			// Don't link to profiling endpoints that are not served.
			landingConfig.Profiling = "false"
		}
		landingConfig.Links = append(landingConfig.Links,
			web.LandingLinks{
				Address: metricsPath,
				Text:    "Metrics",
			},
			web.LandingLinks{
				Address: "/-/healthy",
				Text:    "Healthy",
			},
			web.LandingLinks{
				Address: "/-/ready",
				Text:    "Ready",
			},
		)
		landingPage, err := web.NewLandingPage(landingConfig)
		if err != nil {
			return nil, err
		}
		mux.Handle("/", landingPage)
	}

	// Callers may already serve pprof themselves. Register each endpoint
	// separately so one caller route only suppresses the patterns it actually
	// conflicts with. For example, a methodless /debug/pprof/heap conflicts
	// with GET /debug/pprof/ (more methods vs. more specific path), while the
	// exact endpoints below still do not conflict and stay available.
	if t.EnablePprof {
		for _, r := range []struct {
			pattern string
			handler http.HandlerFunc
		}{
			{"GET /debug/pprof/", pprof.Index},
			{"GET /debug/pprof/cmdline", pprof.Cmdline},
			{"GET /debug/pprof/profile", pprof.Profile},
			{"GET /debug/pprof/symbol", pprof.Symbol},
			{"GET /debug/pprof/trace", pprof.Trace},
		} {
			// A caller route for the same path keeps ownership of that path;
			// registering the GET-specific built-in would otherwise shadow it.
			if callerPaths[patternPath(r.pattern)] {
				continue
			}
			tryHandleFunc(mux, r.pattern, r.handler)
		}
	}

	readHeaderTimeout := defaultReadHeaderTimeout
	if t.provided.ReadHeaderTimeout > 0 {
		readHeaderTimeout = t.provided.ReadHeaderTimeout
	}

	return &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: readHeaderTimeout,
	}, nil
}

// patternPath returns the path portion of a ServeMux pattern, dropping any
// method and host prefix.
func patternPath(pattern string) string {
	fields := strings.Fields(pattern)
	if len(fields) == 0 {
		return ""
	}
	p := fields[len(fields)-1]
	if !strings.HasPrefix(p, "/") {
		if i := strings.IndexByte(p, '/'); i >= 0 {
			p = p[i:]
		}
	}
	return p
}

// tryHandleFunc registers pattern unless it conflicts with an existing route
// on mux. ServeMux panics before modifying its routes when patterns conflict,
// so recovering here leaves the caller's route in place and reports false.
func tryHandleFunc(mux *http.ServeMux, pattern string, handler http.HandlerFunc) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	mux.HandleFunc(pattern, handler)
	return true
}

// okHandler answers liveness and readiness probes without touching the
// metrics handler.
func okHandler(w http.ResponseWriter, _ *http.Request) {
	_, _ = w.Write([]byte("OK\n"))
}

func (t *Runner) defaultLandingConfig() web.LandingConfig {
	landingConfig := t.LandingConfig
	if landingConfig.Name == "" {
		landingConfig.Name = t.name
	}
	if landingConfig.Description == "" {
		landingConfig.Description = t.provided.Description
	}
	if landingConfig.Version == "" {
		landingConfig.Version = version.Info()
	}
	landingConfig.Links = append(landingConfig.Links, t.landingLinks...)
	return landingConfig
}

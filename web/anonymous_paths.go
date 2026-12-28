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
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// validateAnonymousPaths checks the anonymous_paths entries of the HTTP server
// configuration. An entry must be an absolute URL path that can be matched
// literally against the path of a request, so queries, fragments and dot
// segments are refused: they could never match, and an operator who wrote one
// would be left believing a path is open (or protected) when it is not.
func validateAnonymousPaths(paths []string) error {
	for _, p := range paths {
		if !strings.HasPrefix(p, "/") {
			return fmt.Errorf("invalid anonymous_paths entry %q: must start with '/'", p)
		}
		if strings.ContainsAny(p, "?#") {
			return fmt.Errorf("invalid anonymous_paths entry %q: must not contain a query or a fragment", p)
		}
		// A leading '/' makes the first element empty, so look at the rest.
		for _, segment := range strings.Split(p, "/")[1:] {
			if segment == "." || segment == ".." {
				return fmt.Errorf("invalid anonymous_paths entry %q: must not contain '.' or '..' segments", p)
			}
		}
	}
	return nil
}

// isAnonymousPath reports whether the request targets a path listed in
// anonymous_paths. Only exact matches count: /-/healthy does not cover
// /-/healthy/ or /-/healthy/x, and nothing is cleaned or normalized first, so
// /-/healthy/../x is the path /-/healthy/../x and not an alias of /x.
//
// The decoded and the escaped form of the request path must both match. net/http
// routes on the escaped path, where an encoded slash does not separate two
// elements. /-%2Fhealthy decodes to /-/healthy but is routed as a single
// element, and could otherwise reach a different handler than the one the
// operator meant to expose.
func (c *HTTPConfig) isAnonymousPath(r *http.Request) bool {
	if len(c.AnonymousPaths) == 0 {
		return false
	}
	escaped := r.URL.EscapedPath()
	return slices.ContainsFunc(c.AnonymousPaths, func(p string) bool {
		return r.URL.Path == p && escaped == (&url.URL{Path: p}).EscapedPath()
	})
}

// clientCertMissing reports whether client_auth_type demands a client
// certificate that the request did not come with.
//
// During the TLS handshake crypto/tls enforces client_auth_type on every
// connection, unless anonymous_paths relaxed it. The handler repeats the check
// for each request so that it holds whatever the handshake let through. This
// also covers a keep-alive connection that was set up under an earlier
// version of the configuration file, which is read again for every request.
func clientCertMissing(c *TLSConfig, r *http.Request) bool {
	switch c.ClientAuth {
	case "RequireAnyClientCert", "RequireClientCert":
		return r.TLS == nil || len(r.TLS.PeerCertificates) == 0
	case "RequireAndVerifyClientCert":
		return r.TLS == nil || len(r.TLS.VerifiedChains) == 0
	default:
		return false
	}
}

// allowAnonymousPaths relaxes the client certificate policy of cfg when
// anonymous_paths is set, so that a client without a certificate can finish the
// handshake and ask for one of those paths. The handler then rejects the
// requests for every other path (see clientCertMissing).
//
// A certificate that the client does send is still checked during the
// handshake, so a client with a certificate from an unknown CA is refused on
// every path.
func allowAnonymousPaths(cfg *tls.Config, c *Config) {
	if len(c.HTTPConfig.AnonymousPaths) == 0 {
		return
	}

	switch cfg.ClientAuth {
	case tls.RequireAnyClientCert:
		cfg.ClientAuth = tls.RequestClientCert
	case tls.RequireAndVerifyClientCert:
		cfg.ClientAuth = tls.VerifyClientCertIfGiven
	default:
		return
	}

	if cfg.VerifyPeerCertificate != nil {
		// crypto/tls calls VerifyPeerCertificate without any certificate when
		// the client does not send one and the policy does not require it. There
		// is nothing to match against allowed SANs then, and the handler
		// refuses such a client on the paths that are not anonymous.
		verify := cfg.VerifyPeerCertificate
		cfg.VerifyPeerCertificate = func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return nil
			}
			return verify(rawCerts, verifiedChains)
		}
	}
}

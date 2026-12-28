// Copyright 2019 The Prometheus Authors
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
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	port       = getPort()
	testlogger = slog.New(slog.NewTextHandler(os.Stdout, nil))

	ErrorMap = map[string]*regexp.Regexp{
		"HTTP Response to HTTPS":       regexp.MustCompile(`server gave HTTP response to HTTPS client`),
		"No such file":                 regexp.MustCompile(`no such file`),
		"Invalid argument":             regexp.MustCompile(`invalid argument`),
		"YAML error":                   regexp.MustCompile(`yaml`),
		"Invalid ClientAuth":           regexp.MustCompile(`invalid ClientAuth`),
		"TLS handshake":                regexp.MustCompile(`tls`),
		"HTTP Request to HTTPS server": regexp.MustCompile(`HTTP`),
		"Invalid Cert or CertPath":     regexp.MustCompile(`missing one of cert or cert_file`),
		"Invalid Key or KeyPath":       regexp.MustCompile(`missing one of key or key_file`),
		"ClientCA set without policy":  regexp.MustCompile(`client CA's have been configured without a Client Auth Policy`),
		"Bad password":                 regexp.MustCompile(`hashedSecret too short to be a bcrypted password`),
		"Unauthorized":                 regexp.MustCompile(`Unauthorized`),
		"Forbidden":                    regexp.MustCompile(`Forbidden`),
		"Handshake failure":            regexp.MustCompile(`handshake failure`),
		"Unknown cipher":               regexp.MustCompile(`unknown cipher`),
		"Unknown curve":                regexp.MustCompile(`unknown curve`),
		"Unknown TLS version":          regexp.MustCompile(`unknown TLS version`),
		"No HTTP2 cipher":              regexp.MustCompile(`TLSConfig.CipherSuites is missing an HTTP/2-required`),
		// The first token is returned by Go <= 1.17 and the second token is returned by Go >= 1.18.
		"Incompatible TLS version": regexp.MustCompile(`protocol version not supported|no supported versions satisfy MinVersion and MaxVersion`),
		"Bad certificate":          regexp.MustCompile(`bad certificate`),
		"Invalid value":            regexp.MustCompile(`invalid value for`),
		"Invalid header":           regexp.MustCompile(`HTTP header ".*" can not be configured`),
		"Invalid client cert":      regexp.MustCompile(`bad certificate`),
		// Introduced in Go 1.21
		"Certificate required": regexp.MustCompile(`certificate required`),
		"Unknown CA":           regexp.MustCompile(`unknown certificate authority`),
		"Too Many Requests":    regexp.MustCompile(`Too Many Requests`),
		"SANs without required client cert": regexp.MustCompile(
			`client_allowed_sans requires client_auth_type`),
		"No client certificate": regexp.MustCompile(
			`client did not present a certificate to match against client_allowed_sans`),
		"IPv4 TTL out of range": regexp.MustCompile(`ipv4_ttl must be in range`),
		"DSCP out of range":     regexp.MustCompile(`dscp must be in range`),
	}
)

func getPort() string {
	listener, err := net.Listen("tcp", ":0")
	if err != nil {
		panic(err)
	}
	defer listener.Close()
	p := listener.Addr().(*net.TCPAddr).Port
	return fmt.Sprintf(":%v", p)
}

type TestInputs struct {
	Name                string
	Server              func() *http.Server
	YAMLConfigPath      string
	ExpectedError       *regexp.Regexp
	UseTLSClient        bool
	ClientMaxTLSVersion uint16
	CipherSuites        []uint16
	ActualCipher        uint16
	CurvePreferences    []tls.CurveID
	Username            string
	Password            string
	ClientCertificate   string
	Requests            int
}

func TestYAMLFiles(t *testing.T) {
	testTables := []*TestInputs{
		{
			Name:           `path to config yml invalid`,
			YAMLConfigPath: "somefile",
			ExpectedError:  ErrorMap["No such file"],
		},
		{
			Name:           `empty config yml`,
			YAMLConfigPath: "testdata/web_config_empty.yml",
			ExpectedError:  nil,
		},
		{
			Name:           `invalid config yml (invalid structure)`,
			YAMLConfigPath: "testdata/web_config_junk.yml",
			ExpectedError:  ErrorMap["YAML error"],
		},
		{
			Name:           `invalid config yml (invalid key)`,
			YAMLConfigPath: "testdata/web_config_junk_key.yml",
			ExpectedError:  ErrorMap["YAML error"],
		},
		{
			Name:           `invalid config yml (cert path empty)`,
			YAMLConfigPath: "testdata/web_config_noAuth_certPath_empty.bad.yml",
			ExpectedError:  ErrorMap["Invalid Cert or CertPath"],
		},
		{
			Name:           `invalid config yml (cert empty)`,
			YAMLConfigPath: "testdata/web_config_noAuth_cert_empty.bad.yml",
			ExpectedError:  ErrorMap["Invalid Cert or CertPath"],
		},
		{
			Name:           `invalid config yml (key path empty)`,
			YAMLConfigPath: "testdata/web_config_noAuth_keyPath_empty.bad.yml",
			ExpectedError:  ErrorMap["Invalid Key or KeyPath"],
		},
		{
			Name:           `invalid config yml (key empty)`,
			YAMLConfigPath: "testdata/web_config_noAuth_key_empty.bad.yml",
			ExpectedError:  ErrorMap["Invalid Key or KeyPath"],
		},
		{
			Name:           `invalid config yml (cert path and key path empty)`,
			YAMLConfigPath: "testdata/web_config_noAuth_certPath_keyPath_empty.bad.yml",
			ExpectedError:  ErrorMap["Invalid Cert or CertPath"],
		},
		{
			Name:           `invalid config yml (cert path invalid)`,
			YAMLConfigPath: "testdata/web_config_noAuth_certPath_invalid.bad.yml",
			ExpectedError:  ErrorMap["No such file"],
		},
		{
			Name:           `invalid config yml (key path invalid)`,
			YAMLConfigPath: "testdata/web_config_noAuth_keyPath_invalid.bad.yml",
			ExpectedError:  ErrorMap["No such file"],
		},
		{
			Name:           `invalid config yml (cert path and key path invalid)`,
			YAMLConfigPath: "testdata/web_config_noAuth_certPath_keyPath_invalid.bad.yml",
			ExpectedError:  ErrorMap["No such file"],
		},
		{
			Name:           `invalid config yml (invalid ClientAuth)`,
			YAMLConfigPath: "testdata/web_config_noAuth.bad.yml",
			ExpectedError:  ErrorMap["ClientCA set without policy"],
		},
		{
			Name:           `invalid config yml (invalid ClientCAs filepath)`,
			YAMLConfigPath: "testdata/web_config_auth_clientCAs_invalid.bad.yml",
			ExpectedError:  ErrorMap["No such file"],
		},
		{
			Name:           `invalid config yml (invalid user list)`,
			YAMLConfigPath: "testdata/web_config_auth_user_list_invalid.bad.yml",
			ExpectedError:  ErrorMap["Bad password"],
		},
		{
			Name:           `invalid config yml (bad cipher)`,
			YAMLConfigPath: "testdata/web_config_noAuth_inventedCiphers.bad.yml",
			ExpectedError:  ErrorMap["Unknown cipher"],
		},
		{
			Name:           `invalid config yml (bad curves)`,
			YAMLConfigPath: "testdata/web_config_noAuth_inventedCurves.bad.yml",
			ExpectedError:  ErrorMap["Unknown curve"],
		},
		{
			Name:           `invalid config yml (bad TLS version)`,
			YAMLConfigPath: "testdata/web_config_noAuth_wrongTLSVersion.bad.yml",
			ExpectedError:  ErrorMap["Unknown TLS version"],
		},
		{
			Name:           `invalid config yml (client_allowed_sans with optional client cert)`,
			YAMLConfigPath: "testdata/web_config_auth_client_san_optional_cert.bad.yaml",
			ExpectedError:  ErrorMap["SANs without required client cert"],
		},
		{
			Name:           `invalid config yml (client_allowed_sans without client auth)`,
			YAMLConfigPath: "testdata/web_config_auth_client_san_no_client_auth.bad.yaml",
			ExpectedError:  ErrorMap["SANs without required client cert"],
		},
		{
			Name:           `invalid config yml (ipv4_ttl = 0)`,
			YAMLConfigPath: "testdata/web_config_ipv4_ttl_zero.bad.yml",
			ExpectedError:  ErrorMap["IPv4 TTL out of range"],
		},
		{
			Name:           `invalid config yml (ipv4_ttl = 256, uint8 overflow)`,
			YAMLConfigPath: "testdata/web_config_ipv4_ttl_high.bad.yml",
			ExpectedError:  ErrorMap["YAML error"],
		},
		{
			Name:           `invalid config yml (dscp = -1)`,
			YAMLConfigPath: "testdata/web_config_dscp_neg.bad.yml",
			ExpectedError:  ErrorMap["DSCP out of range"],
		},
		{
			Name:           `invalid config yml (dscp = 64)`,
			YAMLConfigPath: "testdata/web_config_dscp_high.bad.yml",
			ExpectedError:  ErrorMap["DSCP out of range"],
		},
		{
			Name:           `valid ip_socket_config yml`,
			YAMLConfigPath: "testdata/web_config_ip_socket.good.yml",
			ExpectedError:  nil,
		},
	}
	for _, testInputs := range testTables {
		t.Run("run/"+testInputs.Name, testInputs.Test)
		t.Run("validate/"+testInputs.Name, testInputs.TestValidate)
	}
}

func TestServerBehaviour(t *testing.T) {
	testTables := []*TestInputs{
		{
			Name:           `empty string YAMLConfigPath and default client`,
			YAMLConfigPath: "",
			ExpectedError:  nil,
		},
		{
			Name:           `empty string YAMLConfigPath and TLS client`,
			YAMLConfigPath: "",
			UseTLSClient:   true,
			ExpectedError:  ErrorMap["HTTP Response to HTTPS"],
		},
		{
			Name:           `valid tls config yml and default client`,
			YAMLConfigPath: "testdata/web_config_noAuth.good.yml",
			ExpectedError:  ErrorMap["HTTP Request to HTTPS server"],
		},
		{
			Name:           `valid tls config yml and tls client`,
			YAMLConfigPath: "testdata/web_config_noAuth.good.yml",
			UseTLSClient:   true,
			ExpectedError:  nil,
		},
		{
			Name:           `valid tls config yml (cert and key inline) and tls client`,
			YAMLConfigPath: "testdata/web_config_noAuth_tlsInline.good.yml",
			UseTLSClient:   true,
			ExpectedError:  nil,
		},
		{
			Name:                `valid tls config yml with TLS 1.1 client`,
			YAMLConfigPath:      "testdata/web_config_noAuth.good.yml",
			UseTLSClient:        true,
			ClientMaxTLSVersion: tls.VersionTLS11,
			ExpectedError:       ErrorMap["Incompatible TLS version"],
		},
		{
			Name:           `valid tls config yml with all ciphers`,
			YAMLConfigPath: "testdata/web_config_noAuth_allCiphers.good.yml",
			UseTLSClient:   true,
			ExpectedError:  nil,
		},
		{
			Name:           `valid tls config yml with some ciphers`,
			YAMLConfigPath: "testdata/web_config_noAuth_someCiphers.good.yml",
			UseTLSClient:   true,
			CipherSuites:   []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
			ExpectedError:  nil,
		},
		{
			Name:           `valid tls config yml with no common cipher`,
			YAMLConfigPath: "testdata/web_config_noAuth_someCiphers.good.yml",
			UseTLSClient:   true,
			CipherSuites:   []uint16{tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA},
			ExpectedError:  ErrorMap["Handshake failure"],
		},
		{
			Name:           `valid tls config yml with multiple client ciphers`,
			YAMLConfigPath: "testdata/web_config_noAuth_someCiphers.good.yml",
			UseTLSClient:   true,
			CipherSuites: []uint16{
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			},
			ActualCipher:  tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			ExpectedError: nil,
		},
		{
			Name:           `valid tls config yml with multiple client ciphers, client chooses cipher`,
			YAMLConfigPath: "testdata/web_config_noAuth_someCiphers_noOrder.good.yml",
			UseTLSClient:   true,
			CipherSuites: []uint16{
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			},
			ActualCipher:  tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			ExpectedError: nil,
		},
		{
			Name:           `valid tls config yml with all curves`,
			YAMLConfigPath: "testdata/web_config_noAuth_allCurves.good.yml",
			UseTLSClient:   true,
			ExpectedError:  nil,
		},
		{
			Name:             `valid tls config yml with some curves`,
			YAMLConfigPath:   "testdata/web_config_noAuth_someCurves.good.yml",
			UseTLSClient:     true,
			CurvePreferences: []tls.CurveID{tls.CurveP521},
			ExpectedError:    nil,
		},
		{
			Name:             `valid tls config yml with no common curves`,
			YAMLConfigPath:   "testdata/web_config_noAuth_someCurves.good.yml",
			UseTLSClient:     true,
			CurvePreferences: []tls.CurveID{tls.CurveP384},
			ExpectedError:    ErrorMap["Handshake failure"],
		},
		{
			Name:           `valid tls config yml with non-http2 ciphers`,
			YAMLConfigPath: "testdata/web_config_noAuth_noHTTP2.good.yml",
			UseTLSClient:   true,
			ExpectedError:  nil,
		},
		{
			Name:           `valid tls config yml with non-http2 ciphers but http2 enabled`,
			YAMLConfigPath: "testdata/web_config_noAuth_noHTTP2Cipher.bad.yml",
			UseTLSClient:   true,
			ExpectedError:  ErrorMap["No HTTP2 cipher"],
		},
		{
			Name:           `valid headers config`,
			YAMLConfigPath: "testdata/web_config_headers.good.yml",
		},
		{
			Name:           `invalid X-Content-Type-Options headers config`,
			YAMLConfigPath: "testdata/web_config_headers_content_type_options.bad.yml",
			ExpectedError:  ErrorMap["Invalid value"],
		},
		{
			Name:           `invalid X-Frame-Options headers config`,
			YAMLConfigPath: "testdata/web_config_headers_frame_options.bad.yml",
			ExpectedError:  ErrorMap["Invalid value"],
		},
		{
			Name:           `HTTP header that can not be overridden`,
			YAMLConfigPath: "testdata/web_config_headers_extra_header.bad.yml",
			ExpectedError:  ErrorMap["Invalid header"],
		},
		{
			Name:              `valid tls config yml and tls client with RequireAnyClientCert (present certificate)`,
			YAMLConfigPath:    "testdata/tls_config_noAuth.requireanyclientcert.good.yml",
			UseTLSClient:      true,
			ClientCertificate: "client_selfsigned",
			ExpectedError:     nil,
		},
		{
			Name:              `valid tls config yml (cert from file, key inline) and tls client with RequireAnyClientCert (present certificate)`,
			YAMLConfigPath:    "testdata/tls_config_noAuth.requireanyclientcert.good.yml",
			UseTLSClient:      true,
			ClientCertificate: "client_selfsigned",
			ExpectedError:     nil,
		},
		{
			Name:              `valid tls config yml and tls client with RequireAndVerifyClientCert (present certificate)`,
			YAMLConfigPath:    "testdata/tls_config_noAuth.requireandverifyclientcert.good.yml",
			UseTLSClient:      true,
			ClientCertificate: "client_selfsigned",
			ExpectedError:     nil,
		},
		{
			Name:              `valid tls config yml and tls client with VerifyPeerCertificate (present good SAN DNS entry)`,
			YAMLConfigPath:    "testdata/web_config_auth_client_san.good.yaml",
			UseTLSClient:      true,
			ClientCertificate: "client2_selfsigned",
			ExpectedError:     nil,
		},
		{
			Name:              `valid tls config yml and tls client with VerifyPeerCertificate (present invalid SAN DNS entries)`,
			YAMLConfigPath:    "testdata/web_config_auth_client_san.bad.yaml",
			UseTLSClient:      true,
			ClientCertificate: "client2_selfsigned",
			ExpectedError:     ErrorMap["Invalid client cert"],
		},
		{
			Name:           "valid rate limiter (no rate limiter set up) that doesn't block",
			YAMLConfigPath: "testdata/web_config_rate_limiter_nonblocking.yaml",
			UseTLSClient:   false,
			Requests:       10,
			ExpectedError:  nil,
		},
		{
			Name:           "valid rate limiter with an interval of one second",
			YAMLConfigPath: "testdata/web_config_rate_limiter_one_second.yaml",
			UseTLSClient:   false,
			Requests:       10,
			ExpectedError:  ErrorMap["Too Many Requests"],
		},
	}
	for _, testInputs := range testTables {
		t.Run(testInputs.Name, testInputs.Test)
	}
}

func TestConfigReloading(t *testing.T) {
	errorChannel := make(chan error, 1)
	var once sync.Once
	recordConnectionError := func(err error) {
		once.Do(func() {
			errorChannel <- err
		})
	}
	defer func() {
		if recover() != nil {
			recordConnectionError(errors.New("Panic in test function"))
		}
	}()

	goodYAMLPath := "testdata/web_config_noAuth.good.yml"
	badYAMLPath := "testdata/web_config_noAuth.good.blocking.yml"

	server := &http.Server{
		Addr: port,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Write([]byte("Hello World!"))
		}),
	}
	defer func() {
		server.Close()
	}()

	go func() {
		defer func() {
			if recover() != nil {
				recordConnectionError(errors.New("Panic starting server"))
			}
		}()
		flagsBadYAMLPath := FlagConfig{
			WebListenAddresses: &([]string{port}),
			WebSystemdSocket:   new(false),
			WebConfigFile:      new(badYAMLPath),
		}
		err := Listen(server, &flagsBadYAMLPath, testlogger)
		recordConnectionError(err)
	}()

	client := getTLSClient("")

	TestClientConnection := func() error {
		time.Sleep(250 * time.Millisecond)
		r, err := client.Get("https://localhost" + port)
		if err != nil {
			return err
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return err
		}
		if string(body) != "Hello World!" {
			return errors.New(string(body))
		}
		return nil
	}

	err := TestClientConnection()
	if err == nil {
		recordConnectionError(errors.New("connection accepted but should have failed"))
	} else {
		swapFileContents(goodYAMLPath, badYAMLPath)
		defer swapFileContents(goodYAMLPath, badYAMLPath)
		err = TestClientConnection()
		if err != nil {
			recordConnectionError(errors.New("connection failed but should have been accepted"))
		} else {
			recordConnectionError(nil)
		}
	}

	err = <-errorChannel
	if err != nil {
		t.Errorf(" *** Failed test: %s *** Returned error: %v", "TestConfigReloading", err)
	}
}

func (test *TestInputs) Test(t *testing.T) {
	errorChannel := make(chan error, 1)
	var once sync.Once
	recordConnectionError := func(err error) {
		once.Do(func() {
			errorChannel <- err
		})
	}
	defer func() {
		if recover() != nil {
			recordConnectionError(errors.New("Panic in test function"))
		}
	}()

	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Write([]byte("Hello World!"))
		}),
	}
	t.Cleanup(func() { server.Close() })
	go func() {
		defer func() {
			if recover() != nil {
				recordConnectionError(errors.New("Panic starting server"))
			}
		}()
		flags := FlagConfig{
			WebListenAddresses: &([]string{port}),
			WebSystemdSocket:   new(false),
			WebConfigFile:      &test.YAMLConfigPath,
		}
		err := ListenAndServe(server, &flags, testlogger)
		recordConnectionError(err)
	}()

	ClientConnection := func() (*http.Response, error) {
		var client *http.Client
		var proto string
		if test.UseTLSClient {
			client = getTLSClient(test.ClientCertificate)
			t := client.Transport.(*http.Transport)
			t.TLSClientConfig.MaxVersion = test.ClientMaxTLSVersion
			if len(test.CipherSuites) > 0 {
				t.TLSClientConfig.CipherSuites = test.CipherSuites
			}
			if len(test.CurvePreferences) > 0 {
				t.TLSClientConfig.CurvePreferences = test.CurvePreferences
			}
			proto = "https"
		} else {
			client = http.DefaultClient
			proto = "http"
		}
		req, err := http.NewRequest("GET", proto+"://localhost"+port, nil)
		if err != nil {
			t.Error(err)
		}
		if test.Username != "" {
			req.SetBasicAuth(test.Username, test.Password)
		}

		return client.Do(req)
	}
	go func() {
		time.Sleep(250 * time.Millisecond)

		for req := 0; req <= test.Requests; req++ {

			r, err := ClientConnection()
			if err != nil {
				recordConnectionError(err)
				return
			}

			if test.ActualCipher != 0 {
				if r.TLS.CipherSuite != test.ActualCipher {
					recordConnectionError(
						fmt.Errorf("bad cipher suite selected. Expected: %s, got: %s",
							tls.CipherSuiteName(test.ActualCipher),
							tls.CipherSuiteName(r.TLS.CipherSuite),
						),
					)
				}
			}

			body, err := io.ReadAll(r.Body)
			if err != nil {
				recordConnectionError(err)
				return
			}
			if string(body) != "Hello World!" {
				recordConnectionError(errors.New(string(body)))
				return
			}
		}
		recordConnectionError(nil)
	}()
	err := <-errorChannel
	if test.isCorrectError(err) == false {
		if test.ExpectedError == nil {
			t.Logf("Expected no error, got error: %v", err)
		} else {
			t.Logf("Expected error matching regular expression: %v", test.ExpectedError)
			t.Logf("Got: %v", err)
		}
		t.Fail()
	}
}

func (test *TestInputs) TestValidate(t *testing.T) {
	validationErr := Validate(test.YAMLConfigPath)
	if test.ExpectedError == nil {
		if validationErr != nil {
			t.Errorf("Expected no error, got error: %v", validationErr)
		}
		return
	}
	if validationErr == nil {
		t.Errorf("Got no error, expected: %v", test.ExpectedError)
		return
	}
	if !test.ExpectedError.MatchString(validationErr.Error()) {
		t.Errorf("Expected error %v, got error: %v", test.ExpectedError, validationErr)
	}
}

func (test *TestInputs) isCorrectError(returnedError error) bool {
	switch {
	case returnedError == nil && test.ExpectedError == nil:
	case returnedError != nil && test.ExpectedError != nil && test.ExpectedError.MatchString(returnedError.Error()):
	default:
		return false
	}
	return true
}

func getTLSClient(clientCertName string) *http.Client {
	cert, err := os.ReadFile("testdata/tls-ca-chain.pem")
	if err != nil {
		panic("Unable to start TLS client. Check cert path")
	}

	var clientCertficate tls.Certificate
	if clientCertName != "" {
		clientCertficate, err = tls.LoadX509KeyPair(
			"testdata/"+clientCertName+".pem",
			"testdata/"+clientCertName+".key",
		)
		if err != nil {
			panic(fmt.Sprintf("failed to load client certificate: %v", err))
		}
	}

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs: func() *x509.CertPool {
					caCertPool := x509.NewCertPool()
					caCertPool.AppendCertsFromPEM(cert)
					return caCertPool
				}(),
				GetClientCertificate: func(_ *tls.CertificateRequestInfo) (*tls.Certificate, error) {
					return &clientCertficate, nil
				},
			},
		},
	}
	return client
}

func swapFileContents(file1, file2 string) error {
	content1, err := os.ReadFile(file1)
	if err != nil {
		return err
	}
	content2, err := os.ReadFile(file2)
	if err != nil {
		return err
	}
	err = os.WriteFile(file1, content2, 0o644)
	if err != nil {
		return err
	}
	err = os.WriteFile(file2, content1, 0o644)
	if err != nil {
		return err
	}
	return nil
}

func TestUsers(t *testing.T) {
	testTables := []*TestInputs{
		{
			Name:           `without basic auth`,
			YAMLConfigPath: "testdata/web_config_users_noTLS.good.yml",
			ExpectedError:  ErrorMap["Unauthorized"],
		},
		{
			Name:           `with correct basic auth`,
			YAMLConfigPath: "testdata/web_config_users_noTLS.good.yml",
			Username:       "dave",
			Password:       "dave123",
			ExpectedError:  nil,
		},
		{
			Name:           `without basic auth and TLS`,
			YAMLConfigPath: "testdata/web_config_users.good.yml",
			UseTLSClient:   true,
			ExpectedError:  ErrorMap["Unauthorized"],
		},
		{
			Name:           `with correct basic auth and TLS`,
			YAMLConfigPath: "testdata/web_config_users.good.yml",
			UseTLSClient:   true,
			Username:       "dave",
			Password:       "dave123",
			ExpectedError:  nil,
		},
		{
			Name:           `with another correct basic auth and TLS`,
			YAMLConfigPath: "testdata/web_config_users.good.yml",
			UseTLSClient:   true,
			Username:       "carol",
			Password:       "carol123",
			ExpectedError:  nil,
		},
		{
			Name:           `with bad password and TLS`,
			YAMLConfigPath: "testdata/web_config_users.good.yml",
			UseTLSClient:   true,
			Username:       "dave",
			Password:       "bad",
			ExpectedError:  ErrorMap["Unauthorized"],
		},
		{
			Name:           `with bad username and TLS`,
			YAMLConfigPath: "testdata/web_config_users.good.yml",
			UseTLSClient:   true,
			Username:       "nonexistent",
			Password:       "nonexistent",
			ExpectedError:  ErrorMap["Unauthorized"],
		},
	}
	for _, testInputs := range testTables {
		t.Run(testInputs.Name, testInputs.Test)
	}
}

func TestTLSConfigIsEnabled(t *testing.T) {
	for _, tc := range []struct {
		name     string
		config   TLSConfig
		expected bool
	}{
		{
			name:     "empty config",
			config:   TLSConfig{},
			expected: false,
		},
		{
			name:     "only non-enabling fields set",
			config:   TLSConfig{MinVersion: tls.VersionTLS12, PreferServerCipherSuites: true},
			expected: false,
		},
		{
			name:     "cert_file and key_file set",
			config:   TLSConfig{TLSCertPath: "server.crt", TLSKeyPath: "server.key"},
			expected: true,
		},
		{
			name:     "inline cert and key set",
			config:   TLSConfig{TLSCert: "cert", TLSKey: "key"},
			expected: true,
		},
		{
			name:     "only client CA file set",
			config:   TLSConfig{ClientCAs: "client_ca.crt"},
			expected: true,
		},
		{
			name:     "only client auth type set",
			config:   TLSConfig{ClientAuth: "RequireAndVerifyClientCert"},
			expected: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.config.IsEnabled(); got != tc.expected {
				t.Errorf("IsEnabled() = %v, expected %v", got, tc.expected)
			}
		})
	}
}

func TestTLSConfigSetDirectory(t *testing.T) {
	dir := t.TempDir()
	abs := filepath.Join(dir, "abs", "server.key")
	c := TLSConfig{TLSCertPath: "server.crt", TLSKeyPath: abs}
	c.SetDirectory("conf")

	if expected := filepath.Join("conf", "server.crt"); c.TLSCertPath != expected {
		t.Errorf("relative TLSCertPath: got %q, expected %q", c.TLSCertPath, expected)
	}
	if c.TLSKeyPath != abs {
		t.Errorf("absolute TLSKeyPath: got %q, expected %q", c.TLSKeyPath, abs)
	}
	if c.ClientCAs != "" {
		t.Errorf("empty ClientCAs: got %q, expected it to stay empty", c.ClientCAs)
	}
}

// TestServeErrorLog checks that errors logged by net/http itself, such as TLS
// handshake failures, go to the logger passed to Serve instead of the log
// package's default logger, and that an ErrorLog set on the server is kept.
func TestServeErrorLog(t *testing.T) {
	for _, tc := range []struct {
		name           string
		serverErrorLog bool
	}{
		{name: "logger passed to Serve"},
		{name: "ErrorLog set on the server", serverErrorLog: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var slogOut, serverOut, defaultOut syncBuffer
			defaultWriter := log.Writer()
			log.SetOutput(&defaultOut)
			t.Cleanup(func() { log.SetOutput(defaultWriter) })

			server := &http.Server{}
			want := &slogOut
			if tc.serverErrorLog {
				server.ErrorLog = log.New(&serverOut, "", 0)
				want = &serverOut
			}
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			configPath := "testdata/web_config_noAuth.good.yml"
			logger := slog.New(slog.NewJSONHandler(&slogOut, nil))
			done := make(chan error, 1)
			go func() {
				done <- Serve(listener, server, &FlagConfig{WebConfigFile: &configPath}, logger)
			}()
			t.Cleanup(func() {
				server.Close()
				listener.Close()
				select {
				case err := <-done:
					if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
						t.Errorf("Serve: %v", err)
					}
				case <-time.After(5 * time.Second):
					t.Error("Serve did not stop")
				}
			})

			// Fail the handshake like a client that does not trust the
			// server certificate.
			conn, err := net.Dial("tcp", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			if err := tls.Client(conn, &tls.Config{RootCAs: x509.NewCertPool(), ServerName: "localhost"}).Handshake(); err == nil {
				t.Fatal("TLS handshake with an untrusted server certificate succeeded")
			}

			// The server logs the error from its connection goroutine.
			msg := "http: TLS handshake error from " + conn.LocalAddr().String()
			deadline := time.Now().Add(5 * time.Second)
			for !strings.Contains(want.String(), msg) {
				if time.Now().After(deadline) {
					t.Fatalf("%q not logged to the expected logger; slog: %q, server.ErrorLog: %q, log package: %q", msg, slogOut.String(), serverOut.String(), defaultOut.String())
				}
				time.Sleep(10 * time.Millisecond)
			}
			if n := strings.Count(slogOut.String()+serverOut.String()+defaultOut.String(), msg); n != 1 {
				t.Errorf("%q logged %d times, want once", msg, n)
			}

			// Every line from the logger passed to Serve is JSON, and the
			// handshake error is logged at warn level.
			for line := range strings.Lines(slogOut.String()) {
				var record struct{ Level, Msg string }
				if err := json.Unmarshal([]byte(line), &record); err != nil {
					t.Fatalf("invalid JSON log line %q: %v", line, err)
				}
				if strings.HasPrefix(record.Msg, msg) && record.Level != slog.LevelWarn.String() {
					t.Errorf("%q logged at level %s, want %s", msg, record.Level, slog.LevelWarn)
				}
			}
		})
	}
}

// TestServeMultipleWithoutListeners checks that ServeMultiple returns an error
// without touching the server when there is nothing to serve.
func TestServeMultipleWithoutListeners(t *testing.T) {
	if err := ServeMultiple(nil, nil, nil, testlogger); err == nil {
		t.Fatal("expected an error when no listeners are provided")
	}
}

// syncBuffer is a bytes.Buffer that is safe to read while a server goroutine
// writes to it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestVerifyPeerCertificateWithoutClientCert(t *testing.T) {
	c := &TLSConfig{ClientAllowedSans: []string{"one"}}
	err := c.VerifyPeerCertificate(nil, nil)
	if err == nil || !ErrorMap["No client certificate"].MatchString(err.Error()) {
		t.Fatalf("expected no client certificate error, got: %v", err)
	}
}

func TestVerifyPeerCertificateHandshakeWithoutClientCert(t *testing.T) {
	cert, err := tls.LoadX509KeyPair("testdata/server.crt", "testdata/server.key")
	if err != nil {
		t.Fatalf("loading server key pair: %v", err)
	}

	tlsConfig := &TLSConfig{ClientAllowedSans: []string{"one"}}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:          []tls.Certificate{cert},
		ClientAuth:            tls.VerifyClientCertIfGiven,
		VerifyPeerCertificate: tlsConfig.VerifyPeerCertificate,
		MinVersion:            tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	type result struct {
		err     error
		recover any
	}
	results := make(chan result, 1)
	go func() {
		var r result
		defer func() {
			r.recover = recover()
			results <- r
		}()
		conn, err := listener.Accept()
		if err != nil {
			r.err = err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		r.err = conn.(*tls.Conn).Handshake()
	}()

	// Under TLS 1.3 the dial may succeed, so only check the server side.
	clientConfig := getTLSClient("").Transport.(*http.Transport).TLSClientConfig
	clientConfig.ServerName = "localhost"
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	clientConn, err := tls.DialWithDialer(dialer, "tcp", listener.Addr().String(), clientConfig)
	if err == nil {
		_ = clientConn.Close()
	}

	r := <-results
	if r.recover != nil {
		t.Fatalf("server panicked during the handshake: %v", r.recover)
	}
	if r.err == nil {
		t.Fatal("expected the server to reject a client that sent no certificate")
	}
	if !ErrorMap["No client certificate"].MatchString(r.err.Error()) {
		t.Fatalf("unexpected server error: %v", r.err)
	}
}

// TestResolveSocketOptions_FlagValidation covers the flag-level range check
// for DSCP. kingpin.Int() accepts any integer, so the only guardrail against
// e.g. --web.dscp=999 silently producing a wrong wire value is the check
// inside resolveSocketOptions.
func TestResolveSocketOptions_FlagValidation(t *testing.T) {
	i := func(v int) *int { return &v }
	emptyFile := new("")
	cases := []struct {
		name      string
		flags     *FlagConfig
		wantErr   bool
		wantMatch string // substring expected in the error
	}{
		{
			name:    "dscp_in_range_lower",
			flags:   &FlagConfig{WebDSCP: i(0), WebConfigFile: emptyFile},
			wantErr: false,
		},
		{
			name:    "dscp_in_range_upper",
			flags:   &FlagConfig{WebDSCP: i(63), WebConfigFile: emptyFile},
			wantErr: false,
		},
		{
			name:    "dscp_sentinel_means_unset",
			flags:   &FlagConfig{WebDSCP: i(-1), WebConfigFile: emptyFile},
			wantErr: false,
		},
		{
			name:      "dscp_above_range",
			flags:     &FlagConfig{WebDSCP: i(999), WebConfigFile: emptyFile},
			wantErr:   true,
			wantMatch: "dscp must be in range 0-63",
		},
		{
			name:      "dscp_negative_but_not_sentinel",
			flags:     &FlagConfig{WebDSCP: i(-5), WebConfigFile: emptyFile},
			wantErr:   true,
			wantMatch: "dscp must be in range 0-63",
		},
		{
			name:      "dscp_one_above_max",
			flags:     &FlagConfig{WebDSCP: i(64), WebConfigFile: emptyFile},
			wantErr:   true,
			wantMatch: "dscp must be in range 0-63",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := resolveSocketOptions(tc.flags)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("resolveSocketOptions: expected error, got nil")
				}
				if !strings.Contains(err.Error(), tc.wantMatch) {
					t.Fatalf("resolveSocketOptions: error %q does not contain %q", err.Error(), tc.wantMatch)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveSocketOptions: unexpected error: %v", err)
			}
		})
	}
}

// TestEffective covers the flag > YAML > default precedence logic. It does
// not exercise socket options or networking -- just the generic helper.
func TestEffective(t *testing.T) {
	u8 := func(v uint8) *uint8 { return &v }
	i := func(v int) *int { return &v }

	t.Run("uint8", func(t *testing.T) {
		cases := []struct {
			name      string
			flag      *uint8
			sentinel  uint8
			yaml      *uint8
			wantVal   uint8
			wantIsSet bool
		}{
			{"all_nil", nil, 0, nil, 0, false},
			{"flag_set", u8(7), 0, nil, 7, true},
			{"yaml_set", nil, 0, u8(3), 3, true},
			{"flag_wins_over_yaml", u8(7), 0, u8(3), 7, true},
			{"flag_is_sentinel_yaml_used", u8(0), 0, u8(3), 3, true},
			{"flag_is_sentinel_yaml_nil", u8(0), 0, nil, 0, false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				gotVal, gotIsSet := effective(tc.flag, tc.sentinel, tc.yaml)
				if gotVal != tc.wantVal || gotIsSet != tc.wantIsSet {
					t.Errorf("effective = (%d, %v), want (%d, %v)", gotVal, gotIsSet, tc.wantVal, tc.wantIsSet)
				}
			})
		}
	})

	t.Run("int_dscp_semantics", func(t *testing.T) {
		// DSCP uses -1 as the not-configured sentinel because 0 is a valid
		// configured value (CS0). Verify both that explicit 0 wins and that
		// -1 from the flag falls through to YAML / default.
		cases := []struct {
			name      string
			flag      *int
			yaml      *int
			wantVal   int
			wantIsSet bool
		}{
			{"flag_dscp_zero_is_configured", i(0), nil, 0, true},
			{"flag_sentinel_yaml_zero", i(-1), i(0), 0, true},
			{"flag_sentinel_yaml_nil", i(-1), nil, 0, false},
			{"flag_dscp_set_wins", i(46), i(16), 46, true},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				gotVal, gotIsSet := effective(tc.flag, -1, tc.yaml)
				if gotVal != tc.wantVal || gotIsSet != tc.wantIsSet {
					t.Errorf("effective = (%d, %v), want (%d, %v)", gotVal, gotIsSet, tc.wantVal, tc.wantIsSet)
				}
			})
		}
	})
}

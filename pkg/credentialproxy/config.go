// Package credentialproxy runs a per-workspace sidecar that replaces
// placeholder credentials with real ones on requests to selected HTTPS hosts.
//
// A workspace with a credential proxy gets three containers next to its dev
// container:
//
//   - the holder owns the network namespace the dev container joins;
//   - the proxy (Envoy) terminates TLS for the configured hosts, swaps a
//     placeholder in Authorization for the real value, and passes every other
//     connection through untouched;
//   - a short-lived redirect container sends the namespace's outbound TCP 443
//     to the proxy.
//
// Real credentials never enter the dev container; they live in the proxy's
// tmpfs and are written with `docker exec`.
package credentialproxy

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Config describes what a workspace's proxy intercepts. Devsy reads it from a
// secret, because it contains the private keys for the intercepted hosts.
type Config struct {
	// CA is the root certificate (PEM) that issued the hosts' certificates.
	// Devsy installs it in the volume-clone container; the dev container's
	// own setup installs it in its trust stores.
	CA string `json:"ca"`
	// Hosts are the intercepted hosts.
	Hosts []Host `json:"hosts"`
	// UpstreamCAs are extra certificates (PEM) the proxy trusts when it
	// connects to the real hosts, in addition to the image's CA bundle.
	UpstreamCAs string `json:"upstreamCAs,omitempty"`
	// Network is the user-defined bridge network the workspace is on
	// (DefaultNetwork when empty); Devsy creates it if it doesn't exist.
	Network string `json:"network,omitempty"`
	// Hostname is the dev container's host name (Docker's default, the
	// holder's short ID, when empty).
	Hostname string `json:"hostname,omitempty"`
}

// Host is one intercepted host.
type Host struct {
	// Name is the host name, matched against the TLS server name.
	Name string `json:"name"`
	// Placeholder is the value clients send in Authorization (as a Bearer or
	// token value, or as the Basic password) to have it replaced.
	Placeholder string `json:"placeholder"`
	// Certificate is the PEM chain the proxy presents for Name, leaf first.
	Certificate string `json:"certificate"`
	// Key is the PEM private key of the leaf certificate.
	Key string `json:"key"`
	// Credential names the Devsy secret that holds the complete Authorization
	// header value, for example "Bearer <token>".
	Credential string `json:"credential"`
}

var (
	hostNamePattern = regexp.MustCompile(
		`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`,
	)
	placeholderPattern = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]{8,}$`)
	credentialPattern  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	networkPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
	containerHostname  = regexp.MustCompile(
		`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$`,
	)
)

// maxHostnameLength is Linux's limit for a host name (HOST_NAME_MAX).
const maxHostnameLength = 64

// ParseConfig reads and validates a configuration.
func ParseConfig(raw []byte) (*Config, error) {
	cfg := &Config{}
	if err := json.Unmarshal(raw, cfg); err != nil {
		return nil, fmt.Errorf("parse credential proxy configuration: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate checks the configuration before anything is started.
func (c *Config) Validate() error {
	if err := validateCertificates("ca", c.CA); err != nil {
		return err
	}
	if c.UpstreamCAs != "" {
		if err := validateCertificates("upstreamCAs", c.UpstreamCAs); err != nil {
			return err
		}
	}
	if err := c.validateNamespace(); err != nil {
		return err
	}
	return c.validateHosts()
}

// NetworkName is the network the holder starts on.
func (c *Config) NetworkName() string {
	if c.Network == "" {
		return DefaultNetwork
	}
	return c.Network
}

func (h Host) validate() error {
	if !hostNamePattern.MatchString(h.Name) {
		return fmt.Errorf("invalid host name %q (lower case, fully qualified)", h.Name)
	}
	if !placeholderPattern.MatchString(h.Placeholder) {
		return fmt.Errorf(
			"%s: invalid placeholder (at least 8 characters of A-Z a-z 0-9 . _ ~ + / = -)",
			h.Name,
		)
	}
	if !credentialPattern.MatchString(h.Credential) {
		return fmt.Errorf("%s: invalid credential secret name %q", h.Name, h.Credential)
	}
	pair, err := tls.X509KeyPair([]byte(h.Certificate), []byte(h.Key))
	if err != nil {
		return fmt.Errorf("%s: certificate and key: %w", h.Name, err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return fmt.Errorf("%s: certificate: %w", h.Name, err)
	}
	if err := leaf.VerifyHostname(h.Name); err != nil {
		return fmt.Errorf("%s: certificate: %w", h.Name, err)
	}
	return nil
}

func validateCertificates(field, raw string) error {
	rest := []byte(raw)
	count := 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return fmt.Errorf("%s: unexpected PEM block %q", field, block.Type)
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return fmt.Errorf("%s: %w", field, err)
		}
		count++
	}
	if count == 0 {
		return fmt.Errorf("%s: no PEM certificate", field)
	}
	if strings.TrimSpace(string(rest)) != "" {
		return fmt.Errorf("%s: unexpected data after the certificates", field)
	}
	return nil
}

// Credentials returns the secret names the hosts use, sorted and without
// duplicates (several hosts may share one credential).
func (c *Config) Credentials() []string {
	var names []string
	for _, host := range c.Hosts {
		if !slices.Contains(names, host.Credential) {
			names = append(names, host.Credential)
		}
	}
	slices.Sort(names)
	return names
}

// HolderDigest identifies the holder's settings. A different digest means the
// holder, and with it the proxy and the dev container, has to be recreated:
// a network namespace's host name and first network are fixed.
func (c *Config) HolderDigest() string {
	raw, _ := json.Marshal([]string{c.NetworkName(), c.Hostname})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])[:16]
}

// Digest identifies the parts of the configuration the running proxy depends
// on. A different digest means the proxy has to be recreated; credentials are
// not part of it, they are replaced in place.
func (c *Config) Digest() string {
	raw, _ := json.Marshal(c)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])[:16]
}

// validateNamespace checks the holder's settings.
func (c *Config) validateNamespace() error {
	if c.Network != "" {
		if !networkPattern.MatchString(c.Network) {
			return fmt.Errorf("credential proxy: invalid network name %q", c.Network)
		}
		if c.Network == "host" || c.Network == "none" {
			return fmt.Errorf(
				"credential proxy: the network can't be %q (the workspace needs its own network namespace)",
				c.Network,
			)
		}
	}
	if c.Hostname != "" &&
		(len(c.Hostname) > maxHostnameLength || !containerHostname.MatchString(c.Hostname)) {
		return fmt.Errorf("credential proxy: invalid hostname %q", c.Hostname)
	}
	return nil
}

func (c *Config) validateHosts() error {
	if len(c.Hosts) == 0 {
		return errors.New("credential proxy configuration has no hosts")
	}
	seen := map[string]bool{}
	for i, host := range c.Hosts {
		if err := host.validate(); err != nil {
			return fmt.Errorf("credential proxy host %d: %w", i, err)
		}
		if seen[host.Name] {
			return fmt.Errorf("credential proxy host %s is listed twice", host.Name)
		}
		seen[host.Name] = true
	}
	return nil
}

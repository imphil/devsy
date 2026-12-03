package credentialproxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path"
	"text/template"
)

// Paths inside the proxy container. RunDir is a tmpfs owned by the proxy user.
const (
	RunDir          = "/run/credential-proxy"
	readyFile       = RunDir + "/ready"
	envoyConfigFile = RunDir + "/envoy.yaml"
	upstreamExtra   = RunDir + "/upstream-extra.pem"
	upstreamCAFile  = RunDir + "/upstream-ca.pem"
	credentialsDir  = RunDir + "/credentials"
	hostsDir        = RunDir + "/hosts"
	swapLuaFile     = "/etc/credential-proxy/swap.lua"

	// ListenPort is the proxy's port on loopback; the redirect rule sends
	// outbound TCP 443 there. Loopback only, so other containers on the same
	// Docker network can't use the workspace's credentials.
	ListenPort = 15001

	swapMark = "x-devsy-credential-swap"
)

func credentialFile(name string) string { return path.Join(credentialsDir, name+".yaml") }

func hostCertificateFile(
	i int,
) string {
	return path.Join(hostsDir, fmt.Sprint(i), "certificate.pem")
}

func hostKeyFile(i int) string { return path.Join(hostsDir, fmt.Sprint(i), "key.pem") }

type envoyHost struct {
	Index          int
	Name           string
	Placeholder    string
	Credential     string
	CredentialFile string
	Certificate    string
	Key            string
}

// The Envoy type URLs make some template lines long.
//
//nolint:lll
var envoyTemplate = template.Must(template.New("envoy").Funcs(template.FuncMap{
	"quote": func(s string) string {
		raw, _ := json.Marshal(s) // a JSON string is a valid YAML scalar
		return string(raw)
	},
}).Parse(`# Rendered by Devsy (pkg/credentialproxy). No admin interface: it would
# listen inside the network namespace the dev container shares.
node:
  id: devsy-credential-proxy
  cluster: devsy
static_resources:
  listeners:
    - name: outbound
      address:
        socket_address:
          address: 127.0.0.1
          port_value: {{.Port}}
      listener_filters:
        - name: envoy.filters.listener.original_dst
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.filters.listener.original_dst.v3.OriginalDst
        - name: envoy.filters.listener.tls_inspector
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.filters.listener.tls_inspector.v3.TlsInspector
      filter_chains:
{{- range .Hosts}}
        - name: host-{{.Index}}
          filter_chain_match:
            server_names: [{{quote .Name}}]
          transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              common_tls_context:
                alpn_protocols: ["h2", "http/1.1"]
                tls_certificates:
                  - certificate_chain:
                      filename: {{quote .Certificate}}
                    private_key:
                      filename: {{quote .Key}}
          filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: host_{{.Index}}
                codec_type: AUTO
                access_log:
                  - name: envoy.access_loggers.stdout
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog
                      log_format:
                        text_format_source:
                          inline_string: "[%START_TIME%] %REQ(:AUTHORITY)% %REQ(:METHOD)% %REQ_WITHOUT_QUERY(:PATH)% %RESPONSE_CODE% swapped=%DYNAMIC_METADATA(devsy.credential_proxy:swapped)%\n"
                        formatters:
                          - name: envoy.formatter.req_without_query
                            typed_config:
                              "@type": type.googleapis.com/envoy.extensions.formatter.req_without_query.v3.ReqWithoutQuery
                route_config:
                  virtual_hosts:
                    - name: host-{{.Index}}
                      domains: ["*"]
                      request_headers_to_remove: [{{quote $.Mark}}]
                      routes:
                        - match:
                            prefix: "/"
                          route:
                            cluster: host-{{.Index}}
                            timeout: 0s
                          metadata:
                            filter_metadata:
                              envoy.filters.http.lua:
                                placeholder: {{quote .Placeholder}}
                http_filters:
                  - name: envoy.filters.http.lua
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua
                      default_source_code:
                        filename: {{quote $.SwapLua}}
                  - name: credential-injector-if-marked
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.common.matching.v3.ExtensionWithMatcher
                      xds_matcher:
                        matcher_list:
                          matchers:
                            - predicate:
                                not_matcher:
                                  single_predicate:
                                    input:
                                      name: request-headers
                                      typed_config:
                                        "@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput
                                        header_name: {{quote $.Mark}}
                                    value_match:
                                      exact: "1"
                              on_match:
                                action:
                                  name: skip
                                  typed_config:
                                    "@type": type.googleapis.com/envoy.extensions.filters.common.matcher.action.v3.SkipFilter
                      extension_config:
                        name: envoy.filters.http.credential_injector
                        typed_config:
                          "@type": type.googleapis.com/envoy.extensions.filters.http.credential_injector.v3.CredentialInjector
                          overwrite: true
                          credential:
                            name: envoy.http.injected_credentials.generic
                            typed_config:
                              "@type": type.googleapis.com/envoy.extensions.http.injected_credentials.generic.v3.Generic
                              credential:
                                name: {{quote .Credential}}
                                sds_config:
                                  path_config_source:
                                    path: {{quote .CredentialFile}}
                                    watched_directory:
                                      path: {{quote $.CredentialsDir}}
                  - name: envoy.filters.http.router
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
{{- end}}
      # Everything else: untouched TCP to where the client was going.
      default_filter_chain:
        name: passthrough
        filters:
          - name: envoy.filters.network.tcp_proxy
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy
              stat_prefix: passthrough
              cluster: passthrough
  clusters:
{{- range .Hosts}}
    - name: host-{{.Index}}
      type: STRICT_DNS
      connect_timeout: 10s
      load_assignment:
        cluster_name: host-{{.Index}}
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address:
                      address: {{quote .Name}}
                      port_value: 443
      transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
          sni: {{quote .Name}}
          common_tls_context:
            validation_context:
              trusted_ca:
                filename: {{quote $.UpstreamCA}}
              match_typed_subject_alt_names:
                - san_type: DNS
                  matcher:
                    exact: {{quote .Name}}
{{- end}}
    - name: passthrough
      type: ORIGINAL_DST
      lb_policy: CLUSTER_PROVIDED
      connect_timeout: 10s
`))

// RenderEnvoyConfig returns the proxy's Envoy configuration.
func RenderEnvoyConfig(cfg *Config) (string, error) {
	data := struct {
		Port           int
		Mark           string
		SwapLua        string
		CredentialsDir string
		UpstreamCA     string
		Hosts          []envoyHost
	}{
		Port:           ListenPort,
		Mark:           swapMark,
		SwapLua:        swapLuaFile,
		CredentialsDir: credentialsDir,
		UpstreamCA:     upstreamCAFile,
	}
	for i, host := range cfg.Hosts {
		data.Hosts = append(data.Hosts, envoyHost{
			Index:          i,
			Name:           host.Name,
			Placeholder:    host.Placeholder,
			Credential:     host.Credential,
			CredentialFile: credentialFile(host.Credential),
			Certificate:    hostCertificateFile(i),
			Key:            hostKeyFile(i),
		})
	}
	var out bytes.Buffer
	if err := envoyTemplate.Execute(&out, data); err != nil {
		return "", fmt.Errorf("render envoy configuration: %w", err)
	}
	return out.String(), nil
}

// credentialDocument is the SDS file Envoy reads a credential from.
func credentialDocument(name, value string) string {
	quoted := func(s string) string {
		raw, _ := json.Marshal(s)
		return string(raw)
	}
	return "resources:\n" +
		"  - \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret\n" +
		"    name: " + quoted(name) + "\n" +
		"    generic_secret:\n" +
		"      secret:\n" +
		"        inline_string: " + quoted(value) + "\n"
}

// configFiles are the files the proxy needs besides its credentials, keyed by
// path in the container.
func configFiles(cfg *Config) (map[string]string, error) {
	envoyConfig, err := RenderEnvoyConfig(cfg)
	if err != nil {
		return nil, err
	}
	files := map[string]string{envoyConfigFile: envoyConfig}
	for i, host := range cfg.Hosts {
		files[hostCertificateFile(i)] = host.Certificate
		files[hostKeyFile(i)] = host.Key
	}
	if cfg.UpstreamCAs != "" {
		files[upstreamExtra] = cfg.UpstreamCAs
	}
	return files, nil
}

// credentialFiles are the credential documents, keyed by path. values maps a
// credential's secret name to its Authorization header value.
func credentialFiles(cfg *Config, values map[string]string) (map[string]string, error) {
	files := map[string]string{}
	for _, name := range cfg.Credentials() {
		value, ok := values[name]
		if !ok || value == "" {
			return nil, fmt.Errorf("credential proxy: no value for credential %s", name)
		}
		files[credentialFile(name)] = credentialDocument(name, value)
	}
	return files, nil
}

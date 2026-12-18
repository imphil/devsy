package credentialproxy

import (
	"context"
	"fmt"

	"github.com/devsy-org/devsy/pkg/provider"
	"github.com/devsy-org/devsy/pkg/secrets"
)

// SecretResolver reads Devsy secrets (secrets.Resolver).
type SecretResolver interface {
	Resolve(ctx context.Context, ref secrets.SecretRef) (secrets.ResolvedSecret, error)
}

// Load reads the configuration from the named secret, then each credential
// it names. It returns the configuration and the credential values by name.
func Load(
	ctx context.Context,
	resolver SecretResolver,
	configSecret string,
) (*Config, map[string]string, error) {
	ref, err := secrets.ParseRef(configSecret)
	if err != nil {
		return nil, nil, fmt.Errorf("credential proxy configuration: %w", err)
	}
	resolved, err := resolver.Resolve(ctx, ref)
	if err != nil {
		return nil, nil, fmt.Errorf("credential proxy configuration %s: %w", configSecret, err)
	}
	cfg, err := ParseConfig([]byte(resolved.Value))
	if err != nil {
		return nil, nil, err
	}
	values := map[string]string{}
	for _, name := range cfg.Credentials() {
		ref, err := secrets.ParseRef(name)
		if err != nil {
			return nil, nil, fmt.Errorf("credential %s: %w", name, err)
		}
		value, err := resolver.Resolve(ctx, ref)
		if err != nil {
			return nil, nil, fmt.Errorf("credential %s: %w", name, err)
		}
		values[name] = value.Value
	}
	return cfg, values, nil
}

// Runtime is what the agent needs to know about the running proxy.
func Runtime(cfg *Config, started Started) *provider.CredentialProxy {
	runtime := &provider.CredentialProxy{
		Holder:              started.Holder,
		CA:                  cfg.CA,
		SharedUserNamespace: started.SharedUserNamespace,
	}
	for _, host := range cfg.Hosts {
		runtime.Hosts = append(runtime.Hosts, provider.CredentialProxyHost{
			Name: host.Name, Placeholder: host.Placeholder,
		})
	}
	return runtime
}

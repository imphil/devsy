package up

import (
	"context"
	"fmt"

	client2 "github.com/devsy-org/devsy/pkg/client"
	"github.com/devsy-org/devsy/pkg/config"
	"github.com/devsy-org/devsy/pkg/credentialproxy"
	"github.com/devsy-org/devsy/pkg/log"
	"github.com/devsy-org/devsy/pkg/secrets"
	workspace2 "github.com/devsy-org/devsy/pkg/workspace"
)

// ensureCredentialProxy starts the workspace's credential proxy before the
// agent runs (--credential-proxy), so the volume clone and the dev container
// can join its network namespace. The agent learns the holder's name, the CA
// and the placeholders through CLIOptions; keys and credentials stay here.
func (cmd *UpCmd) ensureCredentialProxy(
	ctx context.Context,
	devsyConfig *config.Config,
	client client2.BaseWorkspaceClient,
) error {
	cmd.CredentialProxy = nil
	if cmd.CredentialProxySecret == "" {
		return nil
	}
	proxy := workspace2.CredentialProxy(client.WorkspaceConfig())
	if proxy == nil {
		return fmt.Errorf("--credential-proxy needs the docker or podman provider")
	}
	resolver, err := secrets.NewResolverForConfig(devsyConfig, cmd.unlockOptions())
	if err != nil {
		return err
	}
	cfg, values, err := credentialproxy.Load(ctx, resolver, cmd.CredentialProxySecret)
	if err != nil {
		return err
	}
	log.Infof("starting the credential proxy for %d host(s)", len(cfg.Hosts))
	started, err := proxy.Ensure(ctx, cfg, values)
	if err != nil {
		return err
	}
	cmd.CredentialProxy = credentialproxy.Runtime(cfg, started)
	return nil
}

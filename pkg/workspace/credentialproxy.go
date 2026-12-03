package workspace

import (
	"context"

	"github.com/devsy-org/devsy/pkg/credentialproxy"
	"github.com/devsy-org/devsy/pkg/log"
	provider2 "github.com/devsy-org/devsy/pkg/provider"
)

// dockerProviderName is the only provider with credential proxies.
const dockerProviderName = "docker"

// CredentialProxy returns the credential proxy of a workspace, or nil when
// its provider can't have one. Whether it exists is up to the proxy's state.
func CredentialProxy(workspace *provider2.Workspace) *credentialproxy.Proxy {
	if workspace == nil || workspace.Provider.Name != dockerProviderName {
		return nil
	}
	return &credentialproxy.Proxy{
		Docker:      credentialproxy.CommandRunner{Command: ResolveDockerCommand(workspace, "")},
		WorkspaceID: workspace.ID,
	}
}

// StopCredentialProxy stops a workspace's credential proxy after its dev
// container has stopped. Without a proxy it does nothing.
func StopCredentialProxy(ctx context.Context, workspace *provider2.Workspace) error {
	proxy := CredentialProxy(workspace)
	if proxy == nil {
		return nil
	}
	return proxy.Stop(ctx)
}

// removeCredentialProxy removes a deleted workspace's credential proxy. A
// failure is logged, not returned: the workspace is gone either way.
func removeCredentialProxy(ctx context.Context, workspace *provider2.Workspace) {
	proxy := CredentialProxy(workspace)
	if proxy == nil {
		return
	}
	if err := proxy.Remove(ctx); err != nil {
		log.Warnf("remove the credential proxy of workspace %s: %v", workspace.ID, err)
	}
}

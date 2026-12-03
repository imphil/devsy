package workspace

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/devsy-org/devsy/cmd/completion"
	"github.com/devsy-org/devsy/cmd/flags"
	"github.com/devsy-org/devsy/cmd/internal/secretstore"
	"github.com/devsy-org/devsy/pkg/config"
	"github.com/devsy-org/devsy/pkg/credentialproxy"
	"github.com/devsy-org/devsy/pkg/flags/names"
	"github.com/devsy-org/devsy/pkg/output"
	"github.com/devsy-org/devsy/pkg/secrets"
	workspace2 "github.com/devsy-org/devsy/pkg/workspace"
	"github.com/spf13/cobra"
)

// NewCredentialCmd groups the commands for a workspace's credential proxy
// (see `workspace up --credential-proxy`).
func NewCredentialCmd(globalFlags *flags.GlobalFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "credential",
		Short: "Manage a workspace's credential proxy",
	}
	cmd.AddCommand(newCredentialSyncCmd(globalFlags))
	cmd.AddCommand(newCredentialStatusCmd(globalFlags))
	return cmd
}

func workspaceSuggestions(globalFlags *flags.GlobalFlags) func(
	*cobra.Command, []string, string,
) ([]string, cobra.ShellCompDirective) {
	return func(rootCmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return completion.GetWorkspaceSuggestions(rootCmd, completion.SuggestionRequest{
			Context: globalFlags.Context, Provider: globalFlags.Provider,
			Args: args, ToComplete: toComplete, Owner: globalFlags.Owner,
		})
	}
}

func loadCredentialProxy(
	ctx context.Context,
	globalFlags *flags.GlobalFlags,
	args []string,
) (*config.Config, *credentialproxy.Proxy, error) {
	devsyConfig, err := config.LoadConfig(globalFlags.Context, globalFlags.Provider)
	if err != nil {
		return nil, nil, err
	}
	client, err := workspace2.Get(ctx, workspace2.GetOptions{
		DevsyConfig: devsyConfig, Args: args, Owner: globalFlags.Owner,
	})
	if err != nil {
		return nil, nil, err
	}
	proxy := workspace2.CredentialProxy(client.WorkspaceConfig())
	if proxy == nil {
		return nil, nil, fmt.Errorf(
			"workspace %s: only the docker provider has a credential proxy",
			client.Workspace(),
		)
	}
	return devsyConfig, proxy, nil
}

func newCredentialSyncCmd(globalFlags *flags.GlobalFlags) *cobra.Command {
	var configSecret string
	cmd := &cobra.Command{
		Use:   "sync [flags] [workspace-path|workspace-name]",
		Short: "Write the current credentials into a running credential proxy",
		Long: "Reads the credential proxy configuration and its credentials from the secret store " +
			"and writes the credentials into the workspace's running proxy, which uses them for the " +
			"next request. A proxy that restarted gets its configuration again.",
		ValidArgsFunction: workspaceSuggestions(globalFlags),
		RunE: func(cobraCmd *cobra.Command, args []string) error {
			ctx := cobraCmd.Context()
			devsyConfig, proxy, err := loadCredentialProxy(ctx, globalFlags, args)
			if err != nil {
				return err
			}
			resolver, err := secrets.NewResolverForConfig(devsyConfig, secretstore.Options())
			if err != nil {
				return err
			}
			cfg, values, err := credentialproxy.Load(ctx, resolver, configSecret)
			if err != nil {
				return err
			}
			return proxy.Sync(ctx, cfg, values)
		},
	}
	cmd.Flags().StringVar(&configSecret, names.CredentialProxy, "",
		"Secret holding the credential proxy configuration (as for workspace up)")
	_ = cmd.MarkFlagRequired(names.CredentialProxy)
	return cmd
}

func newCredentialStatusCmd(globalFlags *flags.GlobalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "status [flags] [workspace-path|workspace-name]",
		Short: "Show the state of a workspace's credential proxy",
		Long: "Prints missing (no proxy), stopped, waiting (running, but without its configuration, " +
			"e.g. after a restart; run credential sync) or running.",
		ValidArgsFunction: workspaceSuggestions(globalFlags),
		RunE: func(cobraCmd *cobra.Command, args []string) error {
			ctx := cobraCmd.Context()
			_, proxy, err := loadCredentialProxy(ctx, globalFlags, args)
			if err != nil {
				return err
			}
			state, err := proxy.Status(ctx)
			if err != nil {
				return err
			}
			mode, err := output.ResolveMode(globalFlags.ResultFormat)
			if err != nil {
				return err
			}
			if mode == output.ModeJSON {
				return json.NewEncoder(os.Stdout).Encode(struct {
					Workspace string `json:"workspace"`
					Status    string `json:"status"`
				}{proxy.WorkspaceID, state})
			}
			_, err = fmt.Fprintln(os.Stdout, state)
			return err
		},
	}
}

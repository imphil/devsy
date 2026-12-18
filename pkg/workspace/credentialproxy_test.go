package workspace

import (
	"testing"

	"github.com/devsy-org/devsy/pkg/config"
	"github.com/devsy-org/devsy/pkg/credentialproxy"
	"github.com/devsy-org/devsy/pkg/provider"
	"github.com/stretchr/testify/suite"
)

const (
	testPodmanProvider     = "podman"
	testKubernetesProvider = "kubernetes"
)

type LocalEngineTestSuite struct {
	suite.Suite
}

func TestLocalEngineTestSuite(t *testing.T) {
	suite.Run(t, new(LocalEngineTestSuite))
}

func (s *LocalEngineTestSuite) SetupTest() {
	setupTestPathManager(s.T())
	for _, p := range []*provider.ProviderConfig{
		{
			Name: testPodmanProvider,
			Agent: provider.ProviderAgentConfig{
				Local: config.BoolTrue,
				Docker: provider.ProviderDockerDriverConfig{
					Path:    "${PODMAN_PATH}",
					Runtime: testPodmanProvider,
					Env:     map[string]string{"DOCKER_HOST": "${PODMAN_HOST}", "UNSET": "${NOT_SET_ANYWHERE}"},
				},
			},
		},
		{
			Name:  "ssh",
			Agent: provider.ProviderAgentConfig{Docker: provider.ProviderDockerDriverConfig{Path: DefaultDockerCommand}},
		},
		{
			Name:  testKubernetesProvider,
			Agent: provider.ProviderAgentConfig{Local: config.BoolTrue, Driver: provider.KubernetesDriver},
		},
	} {
		p.Exec = provider.ProviderCommands{Command: []string{updateNoopCommand}}
		s.Require().NoError(provider.SaveProviderConfig(presentationContext, p))
	}
}

func (s *LocalEngineTestSuite) TestPodmanProviderHasALocalEngine() {
	engine, ok := ResolveLocalEngine(s.workspace(testPodmanProvider))
	s.Require().True(ok)
	s.Equal("/opt/podman/bin/podman", engine.Command)
	s.Equal([]string{"DOCKER_HOST=unix:///run/user/1000/podman/podman.sock"}, engine.Env)

	proxy := CredentialProxy(s.workspace(testPodmanProvider))
	s.Require().NotNil(proxy)
	s.Equal(credentialproxy.CommandRunner{Command: engine.Command, Env: engine.Env}, proxy.Docker)
}

func (s *LocalEngineTestSuite) TestRemoteOrOtherDriverHasNone() {
	for _, name := range []string{"ssh", testKubernetesProvider, "missing"} {
		_, ok := ResolveLocalEngine(s.workspace(name))
		s.False(ok, name)
		s.Nil(CredentialProxy(s.workspace(name)), name)
	}
	s.Nil(CredentialProxy(nil))
}

func (s *LocalEngineTestSuite) workspace(providerName string) *provider.Workspace {
	return &provider.Workspace{
		ID:      "ws",
		Context: presentationContext,
		Provider: provider.WorkspaceProviderConfig{
			Name: providerName,
			Options: map[string]config.OptionValue{
				"PODMAN_PATH": {Value: "/opt/podman/bin/podman"},
				"PODMAN_HOST": {Value: "unix:///run/user/1000/podman/podman.sock"},
			},
		},
	}
}

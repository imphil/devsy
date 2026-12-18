package agentworkspace

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/devsy-org/devsy/pkg/agent"
	"github.com/devsy-org/devsy/pkg/agent/delivery"
	"github.com/devsy-org/devsy/pkg/agent/tunnel"
	"github.com/devsy-org/devsy/pkg/agent/tunnelserver"
	"github.com/devsy-org/devsy/pkg/compress"
	pkgconfig "github.com/devsy-org/devsy/pkg/config"
	"github.com/devsy-org/devsy/pkg/devcontainer"
	config2 "github.com/devsy-org/devsy/pkg/devcontainer/config"
	"github.com/devsy-org/devsy/pkg/devcontainer/sshtunnel"
	dockerpkg "github.com/devsy-org/devsy/pkg/docker"
	"github.com/devsy-org/devsy/pkg/log"
	"github.com/devsy-org/devsy/pkg/provider"
	"github.com/devsy-org/devsy/pkg/status"
	"github.com/devsy-org/devsy/pkg/workspacelogs"
)

// bootstrapDockerfile builds the image of the disposable container that
// clones a repository into a content volume before any devcontainer image
// exists. The nested "agent workspace up" runs in it, including the
// repository's initializeCommand, so it follows the recipe of the VS Code Dev
// Containers extension's own volume bootstrap image: the devcontainers Alpine
// base (bash, git, common tools) plus the same packages, among them a docker
// CLI able to talk to the daemon dockerConnectionArgs wires in.
//
// Line endings are normalized to LF: a Windows checkout may have converted
// the file to CRLF, and the image tag (bootstrapImageTag) has to match the
// one the release workflow computes from the LF file.
var bootstrapDockerfile = strings.ReplaceAll(bootstrapDockerfileAsEmbedded, "\r\n", "\n")

//go:embed bootstrap.Dockerfile
var bootstrapDockerfileAsEmbedded string

const (
	// bootstrapImageRepository names the bootstrap image, locally and on
	// ghcr.io; the tag is derived from bootstrapDockerfile (see
	// bootstrapImageTag), so a changed recipe gets a new image and an
	// unchanged one is reused.
	bootstrapImageRepository = "devsy-volume-bootstrap"

	// bootstrapMountTarget is where the content volume is mounted inside the
	// bootstrap container, and becomes the nested invocation's ContentFolder
	// (at its worktrees/<uid> subpath).
	bootstrapMountTarget = "/workspace-content"

	bootstrapContainerUser = "root"
)

// runInBootstrapContainer clones a --clone-into-volume workspace's git
// source into its content volume and brings up its real devcontainer
// against that volume. It does this by starting a disposable "bootstrap"
// container that has both the content volume and this process's own docker
// daemon connection mounted in (see startBootstrapContainer/
// dockerConnectionArgs), injecting the devsy agent into it, and running a
// full, unmodified "internal agent workspace up" inside it over the same
// SSH-over-stdio tunnel pattern already used to reach "the machine" from the
// CLI (cmd/workspace/up/agent.go's devsyUpMachineSSH) -- this is one more
// hop of that same pattern, reusing tunnelserver.RunUpServer unchanged for
// credentials and the final result.
//
// Because the nested process sees the content volume as an ordinary local
// directory and reaches the exact same docker daemon through the mounted
// connection, every existing devcontainer.json parsing, image-build and
// container-run code path runs completely unmodified against it. No host-
// disk copy of the repository is ever needed, for parsing or for building.
// The nested invocation carries ContentVolumeMounted=true, so
// pkg/devcontainer/mount.go's getWorkspace mounts the real container's
// workspace folder from the same named volume instead of a host bind path,
// so the content outlives the bootstrap container.
func (cmd *UpCmd) runInBootstrapContainer(
	ctx context.Context,
	workspaceInfo *provider.AgentWorkspaceInfo,
	tunnelClient tunnel.TunnelClient,
) (*config2.Result, error) {
	if workspaceInfo.Agent.Driver != provider.DockerDriver &&
		workspaceInfo.Agent.Driver != "" {
		return nil, fmt.Errorf(
			"clone-into-volume needs the docker driver, got %q",
			workspaceInfo.Agent.Driver,
		)
	}

	env := dockerEnvSlice(workspaceInfo.Agent.Docker.Env)
	dockerCmd := "docker"
	if workspaceInfo.Agent.Docker.Path != "" {
		dockerCmd = workspaceInfo.Agent.Docker.Path
	}

	engine, err := resolveBootstrapEngine(ctx, workspaceInfo, dockerCmd, env)
	if err != nil {
		return nil, err
	}

	volumeName := workspaceInfo.Workspace.ContentVolumeName
	if volumeName == "" {
		volumeName = provider.ContentVolumeName(workspaceInfo.Workspace.Source.GitRepository)
	}

	// Volume, bootstrap image and agent come before the nested agent can
	// report anything, and pulling the image can take a while on first use:
	// report this preparation as the start of cloning, so the CLI does not
	// look stuck. The nested agent reports its own phases through the same
	// reporter (see nestedUpServerOptions).
	reporter := tunnelserver.NewTunnelStatusReporter(ctx, tunnelClient)
	var containerID string
	prepareErr := status.Run(ctx, reporter, status.Operation{
		Phase: status.PhaseCloningRepository,
		Step:  bootstrapPrepareStep,
	}, func(ctx context.Context) error {
		proxy := workspaceInfo.CLIOptions.CredentialProxy
		id, err := prepareBootstrapContainer(ctx, reporter, dockerCmd, env, bootstrapContainerSpec{
			volumeName: volumeName, proxy: proxy, engine: engine,
		})
		containerID = id
		if err != nil {
			return err
		}
		if err := useCredentialProxy(
			ctx,
			bootstrapTarget{dockerCmd, env, containerID},
			proxy,
		); err != nil {
			return fmt.Errorf("bootstrap container: credential proxy: %w", err)
		}
		if err := cmd.injectAgentIntoBootstrapContainer(
			ctx, dockerCmd, env, containerID, workspaceInfo.InjectTimeout,
		); err != nil {
			return fmt.Errorf("inject agent into bootstrap container: %w", err)
		}
		return nil
	})
	if containerID != "" {
		defer func() {
			// use a fresh context: ctx may already be canceled/expired by the time
			// we get here, but the bootstrap container still needs to be torn down.
			var stderr bytes.Buffer
			if stopErr := dockerRun(
				context.WithoutCancel(ctx), dockerCmd, env,
				[]string{"rm", "-f", containerID}, nil, io.Discard, &stderr,
			); stopErr != nil {
				log.Errorf("stop bootstrap container: %s: %v", stderr.String(), stopErr)
			}
		}()
	}
	if prepareErr != nil {
		return nil, prepareErr
	}

	subpath := provider.ContentVolumeSubpath(
		devcontainer.GetRunnerIDFromWorkspace(workspaceInfo.Workspace),
	)

	// Secrets no longer travel inside the workspace info: the nested agent
	// fetches them over its tunnel, so relay them from our own upstream.
	secretResponse, err := tunnelClient.Secrets(ctx, &tunnel.Empty{})
	if err != nil {
		return nil, fmt.Errorf("fetch workspace secrets: %w", err)
	}
	secretsEnv, secretsMount := splitSecrets(secretResponse.GetSecrets())

	// Setup history (lifecycle hook and image build output) is recorded by
	// the nested agent and mirrored hop by hop to the CLI, as in devsyUp:
	// this process is one more hop, so it keeps its own session for the run,
	// accepts the nested agent's records and forwards them upstream.
	run := startProviderRun(workspaceInfo, append(slices.Clone(secretsEnv), secretsMount...))
	hop := tunnelserver.NewSetupLogHop(ctx, tunnelserver.HopOptions{
		Session: run, Upstream: tunnelClient, Receive: true,
	})
	defer hop.Close()

	result, err := runNestedWorkspaceUp(ctx, runNestedWorkspaceUpParams{
		workspaceInfo: workspaceInfo,
		secretsEnv:    secretsEnv,
		secretsMount:  secretsMount,
		// The nested agent reports its phases (cloning, building, starting
		// the container, ...) to us; relay them upstream like our own.
		reporter:              reporter,
		upstream:              tunnelClient,
		setupLogOptions:       hop.Options(),
		setupParentProducerID: run.ProducerID(),
		dockerCmd:             dockerCmd,
		engine:                engine,
		dockerEnv:             env,
		containerID:           containerID,
		mountSubpath:          subpath,
		debug:                 cmd.Debug,
	})
	run.Finish(err, false)
	if !hop.Flush(ctx) && run != nil {
		_ = run.Store.AddCondition(run.RunID, workspacelogs.ConditionInterrupted)
	}
	return result, err
}

// bootstrapPrepareStep names the status step that covers creating the
// content volume and starting the bootstrap container.
const bootstrapPrepareStep = "preparing the source volume"

// bootstrapImageTag identifies the recipe: the first 12 hex digits of the
// SHA-256 of bootstrap.Dockerfile, as the release workflow computes them.
func bootstrapImageTag() string {
	sum := sha256.Sum256([]byte(bootstrapDockerfile))
	return hex.EncodeToString(sum[:])[:12]
}

// bootstrapImage is the local name of the bootstrap image.
func bootstrapImage() string {
	return bootstrapImageRepository + ":" + bootstrapImageTag()
}

// publishedBootstrapImage is where the release workflow of ReleaseRepo
// publishes the bootstrap image (multi-arch), e.g.
// ghcr.io/imphil/devsy-volume-bootstrap:<tag>.
func publishedBootstrapImage() string {
	owner, _, _ := strings.Cut(pkgconfig.ReleaseRepo(), "/")
	return "ghcr.io/" + strings.ToLower(
		owner,
	) + "/" + bootstrapImageRepository + ":" + bootstrapImageTag()
}

// ensureBootstrapImage makes the bootstrap image available locally: already
// there, downloaded from the release's registry (publishedBootstrapImage), or
// as a last resort built from bootstrapDockerfile, which needs the base
// image registry and the Alpine package mirror.
func ensureBootstrapImage(
	ctx context.Context,
	reporter status.Reporter,
	dockerCmd string,
	env []string,
) error {
	image := bootstrapImage()
	if dockerRun(
		ctx,
		dockerCmd,
		env,
		[]string{"image", "inspect", image},
		nil,
		io.Discard,
		io.Discard,
	) == nil {
		return nil
	}
	if pullBootstrapImage(ctx, reporter, dockerCmd, env) == nil {
		return nil
	}
	return status.Run(ctx, reporter, status.Operation{
		Phase: status.PhaseCloningRepository,
		Step:  "building the helper image",
	}, func(ctx context.Context) error {
		var output bytes.Buffer
		args := []string{
			"build", "--tag", image,
			"--label", pkgconfig.DockerManagedLabel + "=" + pkgconfig.LabelValueTrue,
			"-",
		}
		if err := dockerRun(
			ctx, dockerCmd, env, args,
			strings.NewReader(bootstrapDockerfile), &output, &output,
		); err != nil {
			return fmt.Errorf("build %s: %s: %w", image, lastLines(output.String(), 20), err)
		}
		return nil
	})
}

// pullBootstrapImage downloads the published bootstrap image and tags it
// with the local name. A failure (offline registry, no published image for
// this recipe, e.g. a build from upstream) is not fatal: the caller builds.
func pullBootstrapImage(
	ctx context.Context,
	reporter status.Reporter,
	dockerCmd string,
	env []string,
) error {
	published := publishedBootstrapImage()
	var output bytes.Buffer
	var pullErr error
	// The step itself always succeeds: a failed download is not a failure of
	// the clone, the caller builds the image instead.
	_ = status.Run(ctx, reporter, status.Operation{
		Phase: status.PhaseCloningRepository,
		Step:  "downloading the helper image",
	}, func(ctx context.Context) error {
		if err := dockerRun(
			ctx,
			dockerCmd,
			env,
			[]string{"pull", published},
			nil,
			&output,
			&output,
		); err != nil {
			pullErr = fmt.Errorf("pull %s: %s: %w", published, lastLines(output.String(), 5), err)
			return nil
		}
		pullErr = dockerRun(
			ctx,
			dockerCmd,
			env,
			[]string{"tag", published, bootstrapImage()},
			nil,
			&output,
			&output,
		)
		return nil
	})
	if pullErr != nil {
		log.Debugf("bootstrap image not downloaded, building it instead: %v", pullErr)
	}
	return pullErr
}

// lastLines returns at most n trailing lines of text.
func lastLines(text string, n int) string {
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// prepareBootstrapContainer creates the content volume and starts the
// bootstrap container on it (spec without its name), returning the
// container ID.
func prepareBootstrapContainer(
	ctx context.Context,
	reporter status.Reporter,
	dockerCmd string,
	env []string,
	spec bootstrapContainerSpec,
) (string, error) {
	volumeName := spec.volumeName
	localDelivery := &delivery.LocalDockerDelivery{DockerCommand: dockerCmd, Environment: env}
	// The content volume is shared by every workspace of the same repository,
	// so it carries no workspace ID: per-workspace label cleanup must never
	// find it. A workspace delete releases its share via
	// delivery.ContentVolumeReleaser instead.
	labels := pkgconfig.DockerVolumeLabels("", pkgconfig.VolumeRoleContent)
	delete(labels, pkgconfig.DockerWorkspaceIDLabel)
	if err := localDelivery.CreateVolume(ctx, volumeName, labels); err != nil {
		return "", fmt.Errorf("create content volume: %w", err)
	}

	if err := ensureBootstrapImage(ctx, reporter, dockerCmd, env); err != nil {
		return "", err
	}

	name := bootstrapContainerName(volumeName)
	// best-effort cleanup of a leftover container from a previous failed attempt
	_ = dockerRun(ctx, dockerCmd, env, []string{"rm", "-f", name}, nil, io.Discard, io.Discard)

	spec.name = name
	containerID, err := startBootstrapContainer(ctx, dockerCmd, env, spec)
	if err != nil {
		// It may have started even though its ID could not be read.
		_ = dockerRun(
			context.WithoutCancel(ctx), dockerCmd, env,
			[]string{"rm", "-f", name}, nil, io.Discard, io.Discard,
		)
		return "", fmt.Errorf("start bootstrap container: %w", err)
	}
	return containerID, nil
}

func bootstrapContainerName(volumeName string) string {
	return volumeName + "-bootstrap"
}

// bootstrapContainerSpec describes the bootstrap container to start.
type bootstrapContainerSpec struct {
	name       string
	volumeName string
	// proxy is the workspace's credential proxy, nil without one.
	proxy *provider.CredentialProxy
	// engine connects the container to the engine.
	engine bootstrapEngine
}

func startBootstrapContainer(
	ctx context.Context,
	dockerCmd string,
	env []string,
	spec bootstrapContainerSpec,
) (string, error) {
	var stdout bytes.Buffer
	args := []string{
		"run", "-d", "--rm",
		"--name", spec.name,
		"--mount", fmt.Sprintf(
			"type=volume,source=%s,target=%s", spec.volumeName, bootstrapMountTarget,
		),
	}
	if spec.proxy != nil {
		// The clone goes through the workspace's credential proxy, like
		// everything the dev container does later.
		args = append(args, spec.proxy.JoinArgs()...)
	}
	args = append(args, spec.engine.runArgs...)
	args = append(args, "--entrypoint", "sleep", bootstrapImage(), "infinity")
	// stderr stays separate: when the image is not present yet, docker run
	// reports the pull there ("Unable to find image ... locally", progress),
	// and only stdout carries the container ID.
	var stderr bytes.Buffer
	if err := dockerRun(ctx, dockerCmd, env, args, nil, &stdout, &stderr); err != nil {
		return "", fmt.Errorf(
			"%s: %w",
			strings.TrimSpace(stderr.String()+"\n"+stdout.String()),
			err,
		)
	}
	return parseContainerID(stdout.String())
}

// useCredentialProxy prepares the bootstrap container for a workspace with a
// credential proxy: it trusts the proxy's CA and gets the placeholders as git
// (netrc) credentials, which the proxy replaces with the real ones. The
// placeholders aren't secret; the real credentials never enter the container.
// bootstrapTarget is a running bootstrap container and how to reach docker.
type bootstrapTarget struct {
	dockerCmd   string
	env         []string
	containerID string
}

func useCredentialProxy(
	ctx context.Context,
	target bootstrapTarget,
	proxy *provider.CredentialProxy,
) error {
	if proxy == nil {
		return nil
	}
	dockerCmd, env, containerID := target.dockerCmd, target.env, target.containerID
	var stderr bytes.Buffer
	trust := `cat >/usr/local/share/ca-certificates/devsy-credential-proxy.crt && ` +
		`if command -v update-ca-certificates >/dev/null; then update-ca-certificates >/dev/null 2>&1; ` +
		`else cat /usr/local/share/ca-certificates/devsy-credential-proxy.crt >>/etc/ssl/certs/ca-certificates.crt; fi`
	if err := dockerExec(
		ctx, dockerCmd, env, containerID, trust, strings.NewReader(proxy.CA), io.Discard, &stderr,
	); err != nil {
		return fmt.Errorf("trust the CA: %s: %w", strings.TrimSpace(stderr.String()), err)
	}
	var netrc strings.Builder
	for _, host := range proxy.Hosts {
		fmt.Fprintf(&netrc, "machine %s login devsy password %s\n", host.Name, host.Placeholder)
	}
	stderr.Reset()
	if err := dockerExec(
		ctx, dockerCmd, env, containerID, `umask 077 && cat >"$HOME/.netrc"`,
		strings.NewReader(netrc.String()), io.Discard, &stderr,
	); err != nil {
		return fmt.Errorf("write netrc: %s: %w", strings.TrimSpace(stderr.String()), err)
	}
	return nil
}

// parseContainerID returns the container ID that "docker run -d" prints as
// its last line of output.
func parseContainerID(output string) (string, error) {
	lines := strings.Fields(output)
	if len(lines) == 0 {
		return "", fmt.Errorf("docker run printed no container ID")
	}
	id := lines[len(lines)-1]
	if !containerIDPattern.MatchString(id) {
		return "", fmt.Errorf("docker run printed no container ID: %q", strings.TrimSpace(output))
	}
	return id, nil
}

var containerIDPattern = regexp.MustCompile(`^[0-9a-f]{12,64}$`)

// podmanSocketTarget is where the bootstrap container finds Podman's API
// socket.
const podmanSocketTarget = "/run/podman/podman.sock"

// bootstrapEngine is how the bootstrap container, and the nested agent in it,
// reach the engine this process uses.
type bootstrapEngine struct {
	// runArgs connect the bootstrap container to the engine.
	runArgs []string
	// podman: the nested agent uses podman-remote through Podman's API
	// socket instead of this process's CLI and environment.
	podman bool
}

// resolveBootstrapEngine connects Docker through its socket or DOCKER_HOST
// (dockerConnectionArgs). Podman's CLI on this computer can't run inside the
// container, and its engine may run in a machine: the container gets the
// engine's API socket (its path as the engine sees it, which inside a Podman
// machine is the machine's) and podman-remote.
func resolveBootstrapEngine(
	ctx context.Context,
	info *provider.AgentWorkspaceInfo,
	dockerCmd string,
	env []string,
) (bootstrapEngine, error) {
	runtime, err := dockerpkg.RuntimeFromName(info.Agent.Docker.Runtime)
	if err != nil {
		return bootstrapEngine{}, err
	}
	if info.Agent.Docker.Runtime == "" {
		runtime = dockerpkg.DetectRuntime(dockerCmd)
	}
	if runtime.Name() != dockerpkg.RuntimePodman {
		return bootstrapEngine{runArgs: dockerConnectionArgs(env)}, nil
	}
	var out, stderr bytes.Buffer
	if err := dockerRun(
		ctx, dockerCmd, env,
		[]string{"info", "--format", "{{.Host.RemoteSocket.Path}}"},
		nil, &out, &stderr,
	); err != nil {
		return bootstrapEngine{}, fmt.Errorf(
			"podman's API socket: %s: %w", strings.TrimSpace(stderr.String()), err,
		)
	}
	socket := strings.TrimPrefix(strings.TrimSpace(out.String()), "unix://")
	if socket == "" {
		return bootstrapEngine{}, fmt.Errorf("podman reports no API socket")
	}
	return bootstrapEngine{
		runArgs: []string{
			"--mount", "type=bind,source=" + socket + ",target=" + podmanSocketTarget,
			// SELinux (Fedora CoreOS in a machine) keeps containers off the socket.
			"--security-opt", "label=disable",
		},
		podman: true,
	}, nil
}

// applyToNested points the nested agent at the engine from inside the
// bootstrap container.
func (e bootstrapEngine) applyToNested(nested *provider.AgentWorkspaceInfo) {
	if !e.podman {
		return
	}
	nested.Agent.Docker.Path = "podman-remote"
	nested.Agent.Docker.Runtime = string(dockerpkg.RuntimePodman)
	nested.Agent.Docker.Elevation = ""
	nested.Agent.Docker.Env = map[string]string{
		"CONTAINER_HOST": "unix://" + podmanSocketTarget,
	}
}

// dockerConnectionArgs returns the docker run flags that give the bootstrap
// container access to the same docker daemon this process itself talks to,
// so the nested "internal agent workspace up" running inside it can build
// and start the real devcontainer on that same daemon instead of a nested
// Docker-in-Docker. When the resolved docker environment points at a
// remote/TCP daemon, the connection details are passed through as
// environment (and, for TLS setups, a bind-mounted cert directory);
// otherwise the local docker socket is bind-mounted, which covers Docker
// Desktop, plain Linux dockerd, Colima and similar local setups.
func dockerConnectionArgs(env []string) []string {
	host := lookupEnv(env, "DOCKER_HOST")
	if host == "" {
		return []string{
			"--mount", "type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock",
		}
	}

	args := []string{"-e", "DOCKER_HOST=" + host}
	if certPath := lookupEnv(env, "DOCKER_CERT_PATH"); certPath != "" {
		args = append(
			args,
			"-e", "DOCKER_CERT_PATH="+certPath,
			"--mount", fmt.Sprintf("type=bind,source=%s,target=%s", certPath, certPath),
		)
	}
	if tlsVerify := lookupEnv(env, "DOCKER_TLS_VERIFY"); tlsVerify != "" {
		args = append(args, "-e", "DOCKER_TLS_VERIFY="+tlsVerify)
	}
	return args
}

func lookupEnv(env []string, key string) string {
	prefix := key + "="
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, prefix); ok {
			return v
		}
	}
	return os.Getenv(key)
}

func dockerEnvSlice(env map[string]string) []string {
	var out []string
	for k, v := range env {
		out = append(out, k+"="+v)
	}
	return out
}

// dockerRun shells out to the docker CLI directly (not through
// pkg/agent/delivery, which only exposes volume-lifecycle helpers) for the
// bootstrap container's own lifecycle: start, teardown, and (via
// dockerExec) command execution inside it.
func dockerRun(
	ctx context.Context,
	dockerCmd string,
	env []string,
	args []string,
	stdin io.Reader,
	stdout, stderr io.Writer,
) error {
	// #nosec G204 -- args are constructed internally, not from user input
	c := exec.CommandContext(ctx, dockerCmd, args...)
	if env != nil {
		c.Env = append(os.Environ(), env...)
	}
	c.Stdin = stdin
	c.Stdout = stdout
	c.Stderr = stderr
	return c.Run()
}

func dockerExec(
	ctx context.Context,
	dockerCmd string,
	env []string,
	containerID, command string,
	stdin io.Reader,
	stdout, stderr io.Writer,
) error {
	args := []string{"exec"}
	if stdin != nil {
		args = append(args, "-i")
	}
	args = append(args, "-u", bootstrapContainerUser, containerID, "sh", "-c", command)
	return dockerRun(ctx, dockerCmd, env, args, stdin, stdout, stderr)
}

func (cmd *UpCmd) injectAgentIntoBootstrapContainer(
	ctx context.Context,
	dockerCmd string,
	env []string,
	containerID string,
	timeout time.Duration,
) error {
	err := agent.InjectAgent(ctx, &agent.InjectOptions{
		Exec: func(ctx context.Context, command string, stdin io.Reader, stdout, stderr io.Writer) error {
			return dockerExec(ctx, dockerCmd, env, containerID, command, stdin, stdout, stderr)
		},
		IsLocal:                     false,
		RemoteAgentPath:             pkgconfig.ContainerDevsyHelperLocation,
		DownloadURL:                 pkgconfig.DefaultAgentDownloadURL(),
		PreferDownloadFromRemoteUrl: new(false),
		Timeout:                     timeout,
	})
	if err != nil {
		return fmt.Errorf("inject agent: %w", err)
	}
	return nil
}

type runNestedWorkspaceUpParams struct {
	workspaceInfo *provider.AgentWorkspaceInfo
	secretsEnv    []string
	secretsMount  []string
	dockerCmd     string
	dockerEnv     []string
	engine        bootstrapEngine
	containerID   string
	mountSubpath  string
	debug         bool
	reporter      status.Reporter
	// upstream is this agent's tunnel to the CLI: the nested agent's GitHub
	// CLI account requests (for lifecycle hooks) are relayed over it.
	upstream tunnel.TunnelClient
	// setupLogOptions accept the nested agent's setup history (see
	// tunnelserver.SetupLogHop); setupParentProducerID chains its producer
	// to this hop's.
	setupLogOptions       []tunnelserver.Option
	setupParentProducerID string
}

// runNestedWorkspaceUp runs "internal agent workspace up" inside
// containerID (the bootstrap container), over the same kind of SSH-over-
// stdio tunnel and agent-injection machinery used everywhere else in this
// codebase (e.g. cmd/workspace/up/agent.go's devsyUpMachineSSH) -- this is
// just one more hop of the same pattern. Credentials are served fresh from
// this process's own environment via tunnelserver.RunUpServer, exactly like
// every other tier boundary in devsy already works.
func runNestedWorkspaceUp(
	ctx context.Context,
	p runNestedWorkspaceUpParams,
) (*config2.Result, error) {
	nested := provider.CloneAgentWorkspaceInfo(p.workspaceInfo)
	nested.CLIOptions.SetupParentProducerID = p.setupParentProducerID
	nested.ContentFolder = bootstrapMountTarget + "/" + p.mountSubpath
	nested.ContentVolumeMounted = true
	nested.ContentVolumeSubpath = p.mountSubpath
	p.engine.applyToNested(nested)

	marshalled, err := json.Marshal(nested)
	if err != nil {
		return nil, fmt.Errorf("marshal nested workspace info: %w", err)
	}
	compressed, err := compress.Compress(string(marshalled))
	if err != nil {
		return nil, fmt.Errorf("compress nested workspace info: %w", err)
	}

	upCommand := buildNestedUpCommand(compressed, p.debug)
	sshTunnelCmd := buildSSHTunnelCommand(p.debug)

	agentInjectFunc := func(
		cancelCtx context.Context,
		sshCmd string,
		sshTunnelStdinReader io.Reader, sshTunnelStdoutWriter io.Writer,
		writer io.WriteCloser,
	) error {
		return dockerExec(
			cancelCtx, p.dockerCmd, p.dockerEnv, p.containerID, sshCmd,
			sshTunnelStdinReader, sshTunnelStdoutWriter, writer,
		)
	}

	return sshtunnel.ExecuteCommand(ctx, sshtunnel.ExecuteCommandOptions{
		Client:         nil,
		AddPrivateKeys: false,
		AgentInject:    agentInjectFunc,
		SSHCommand:     sshTunnelCmd,
		Command:        upCommand,
		TunnelServerFunc: func(
			ctx context.Context,
			stdin io.WriteCloser,
			stdout io.Reader,
		) (*config2.Result, error) {
			// The nested agent stands in for the host (see
			// hostDockerCredentials): its initializeCommand and image pulls
			// get this process's Docker logins, whatever
			// InjectDockerCredentials says about the dev container.
			return tunnelserver.RunUpServer(ctx, tunnelserver.UpSpec{
				Reader:                 stdout,
				Writer:                 stdin,
				AllowGitCredentials:    p.workspaceInfo.Agent.InjectGitCredentials == pkgconfig.BoolTrue,
				AllowDockerCredentials: true,
				Workspace:              p.workspaceInfo.Workspace,
				Options:                nestedUpServerOptions(p),
			})
		},
	})
}

// nestedUpServerOptions configures the tunnel server the nested agent talks
// to: it serves the relayed secrets and forwards the nested agent's status
// events and setup history upstream, so the CLI sees the same phases and
// lifecycle output as without a bootstrap container.
func nestedUpServerOptions(p runNestedWorkspaceUpParams) []tunnelserver.Option {
	return append([]tunnelserver.Option{
		tunnelserver.WithSecrets(p.secretsEnv, p.secretsMount),
		tunnelserver.WithStatusReporter(p.reporter),
		tunnelserver.WithGitHubCredentialsUpstream(p.upstream),
	}, p.setupLogOptions...)
}

func buildSSHTunnelCommand(debug bool) string {
	cmd := fmt.Sprintf("'%s' internal ssh-server --stdio", pkgconfig.ContainerDevsyHelperLocation)
	if debug {
		cmd += " --debug"
	}
	return cmd
}

func buildNestedUpCommand(workspaceInfoCompressed string, debug bool) string {
	cmd := fmt.Sprintf(
		"%q internal agent workspace up --workspace-info %q",
		pkgconfig.ContainerDevsyHelperLocation,
		workspaceInfoCompressed,
	)
	if debug {
		cmd += " --debug"
	}
	return cmd
}

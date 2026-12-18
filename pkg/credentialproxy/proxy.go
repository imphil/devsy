package credentialproxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os/exec"
	"sort"
	"strings"
	"time"

	pkgconfig "github.com/devsy-org/devsy/pkg/config"
)

// Labels on the holder and proxy containers.
const (
	WorkspaceLabel = pkgconfig.ReverseDomain + ".credential-proxy.workspace"
	RoleLabel      = pkgconfig.ReverseDomain + ".credential-proxy.role"
	DigestLabel    = pkgconfig.ReverseDomain + ".credential-proxy.digest"

	roleHolder = "holder"
	roleProxy  = "proxy"

	// DefaultNetwork is the user-defined bridge network holders start on
	// when the configuration names none. User-defined, so the workspace uses
	// Docker's embedded DNS.
	DefaultNetwork = "devsy-credential-proxy"

	proxyUser  = "101:101"
	holderUser = "65534:65534"
)

// docker command words used more than once.
const (
	argFormat     = "--format"
	argPlatform   = "--platform"
	argLabel      = "--label"
	argNetwork    = "--network"
	argName       = "--name"
	argImage      = "image"
	argInspect    = "inspect"
	argContainer  = "container"
	argExec       = "exec"
	argRun        = "run"
	argUser       = "--user"
	argNetworkCmd = "network"
	argRm         = "rm"
	argForce      = "--force"
)

// ErrNotRunning is returned when the proxy of a workspace isn't running.
var ErrNotRunning = errors.New("credential proxy is not running")

// Runner runs docker commands. stdin may be nil.
type Runner interface {
	Run(ctx context.Context, args []string, stdin io.Reader) (string, error)
}

// CommandRunner runs a docker-compatible binary.
type CommandRunner struct {
	Command string
	Env     []string
}

// Run implements Runner. Errors carry the command's output.
func (r CommandRunner) Run(ctx context.Context, args []string, stdin io.Reader) (string, error) {
	// The docker binary comes from the provider configuration.
	//nolint:gosec
	cmd := exec.CommandContext(ctx, r.Command, args...)
	if len(r.Env) > 0 {
		cmd.Env = append(cmd.Environ(), r.Env...)
	}
	cmd.Stdin = stdin
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		message := strings.TrimSpace(stderr.String())
		if message == "" {
			message = strings.TrimSpace(stdout.String())
		}
		return stdout.String(), fmt.Errorf("%s %s: %s: %w", r.Command, args[0], message, err)
	}
	return stdout.String(), nil
}

// Proxy manages the credential proxy of one workspace.
type Proxy struct {
	Docker      Runner
	WorkspaceID string

	// engine is set by Ensure.
	engine Engine
}

// Started is a running proxy as the dev container joins it.
type Started struct {
	// Holder is the holder's container ID. A new ID means the holder was
	// recreated, and so has to be the dev container.
	Holder string
	// SharedUserNamespace: see provider.CredentialProxy.
	SharedUserNamespace bool
}

// runDirOptions are the proxy's tmpfs options, in a form Docker and Podman
// both accept (Podman has no uid=/gid= for tmpfs, Docker no U). Only uid 101
// runs in the proxy container, and it writes with umask 077, so its files are
// 0600 regardless.
const runDirOptions = "mode=1777"

// HolderName is the container that owns the workspace's network namespace.
func (p *Proxy) HolderName() string { return "devsy-" + p.WorkspaceID + "-holder" }

// ProxyName is the workspace's Envoy container.
func (p *Proxy) ProxyName() string { return "devsy-" + p.WorkspaceID + "-proxy" }

// Ensure starts the workspace's holder and proxy (creating them if needed),
// writes the configuration and credentials into the proxy, and applies the
// redirect rule. values maps each credential's secret name to its
// Authorization header value. It returns how the dev container joins the
// holder.
func (p *Proxy) Ensure(
	ctx context.Context,
	cfg *Config,
	values map[string]string,
) (Started, error) {
	files, err := p.allFiles(cfg, values)
	if err != nil {
		return Started{}, err
	}
	p.engine, err = EngineInfo(ctx, p.Docker)
	if err != nil {
		return Started{}, err
	}
	image, err := EnsureImage(ctx, p.Docker, p.engine.Arch)
	if err != nil {
		return Started{}, err
	}
	platform := "linux/" + p.engine.Arch
	if err := p.startContainers(ctx, cfg, image, platform); err != nil {
		return Started{}, err
	}
	if err := p.configure(ctx, files); err != nil {
		return Started{}, err
	}
	if err := p.redirect(ctx, image, platform); err != nil {
		return Started{}, err
	}
	holder, err := p.holderID(ctx)
	if err != nil {
		return Started{}, err
	}
	return Started{Holder: holder, SharedUserNamespace: p.engine.SharedUserNamespace}, nil
}

// Sync writes the current credentials into the running proxy. A proxy that
// restarted without its configuration (its tmpfs is empty then) gets
// everything again.
func (p *Proxy) Sync(ctx context.Context, cfg *Config, values map[string]string) error {
	state, err := p.inspect(ctx, p.ProxyName())
	if err != nil {
		return err
	}
	if state == nil || !state.Running {
		return fmt.Errorf("workspace %s: %w", p.WorkspaceID, ErrNotRunning)
	}
	if state.Digest != cfg.Digest() {
		return fmt.Errorf(
			"workspace %s: the credential proxy runs a different configuration; start the workspace to apply it",
			p.WorkspaceID,
		)
	}
	if !p.ready(ctx) {
		files, err := p.allFiles(cfg, values)
		if err != nil {
			return err
		}
		return p.configure(ctx, files)
	}
	files, err := credentialFiles(cfg, values)
	if err != nil {
		return err
	}
	return p.writeFiles(ctx, files)
}

// Stop stops the proxy and the holder. Stop the dev container first: it
// loses its network with the holder.
func (p *Proxy) Stop(ctx context.Context) error {
	for _, name := range []string{p.ProxyName(), p.HolderName()} {
		state, err := p.inspect(ctx, name)
		if err != nil {
			return err
		}
		if state == nil || !state.Running {
			continue
		}
		if _, err := p.Docker.Run(ctx, []string{"stop", "--time", "5", name}, nil); err != nil {
			return err
		}
	}
	return nil
}

// Remove removes the proxy and the holder.
func (p *Proxy) Remove(ctx context.Context) error {
	for _, name := range []string{p.ProxyName(), p.HolderName()} {
		state, err := p.inspect(ctx, name)
		if err != nil {
			return err
		}
		if state == nil {
			continue
		}
		if _, err := p.Docker.Run(ctx, []string{argRm, argForce, name}, nil); err != nil {
			return err
		}
	}
	return nil
}

// Status values.
const (
	StatusMissing = "missing" // no proxy for this workspace
	StatusStopped = "stopped"
	StatusWaiting = "waiting" // running, but not configured (e.g. restarted)
	StatusRunning = "running"
)

// Status reports the workspace's proxy.
func (p *Proxy) Status(ctx context.Context) (string, error) {
	state, err := p.inspect(ctx, p.ProxyName())
	if err != nil {
		return "", err
	}
	switch {
	case state == nil:
		return StatusMissing, nil
	case !state.Running:
		return StatusStopped, nil
	case !p.ready(ctx) || !p.listening(ctx):
		return StatusWaiting, nil
	default:
		return StatusRunning, nil
	}
}

// joinUserns makes the proxy and the redirect join the holder's user
// namespace (rootless Podman, see provider.CredentialProxy).
func (p *Proxy) joinUserns() []string {
	if !p.engine.SharedUserNamespace {
		return nil
	}
	return []string{"--userns", "container:" + p.HolderName()}
}

func (p *Proxy) holderID(ctx context.Context) (string, error) {
	holder, err := p.inspect(ctx, p.HolderName())
	if err != nil {
		return "", err
	}
	if holder == nil {
		return "", fmt.Errorf("credential proxy holder %s disappeared", p.HolderName())
	}
	return holder.ID, nil
}

func (p *Proxy) allFiles(cfg *Config, values map[string]string) (map[string]string, error) {
	files, err := configFiles(cfg)
	if err != nil {
		return nil, err
	}
	credentials, err := credentialFiles(cfg, values)
	if err != nil {
		return nil, err
	}
	maps.Copy(files, credentials)
	return files, nil
}

func (p *Proxy) startContainers(ctx context.Context, cfg *Config, image, platform string) error {
	if err := p.ensureNetwork(ctx, cfg.NetworkName()); err != nil {
		return err
	}
	if err := p.ensureHolder(ctx, cfg, image, platform); err != nil {
		return err
	}
	return p.ensureProxy(ctx, cfg, image, platform)
}

func (p *Proxy) configure(ctx context.Context, files map[string]string) error {
	if err := p.writeFiles(ctx, files); err != nil {
		return err
	}
	return p.waitListening(ctx)
}

func (p *Proxy) redirect(ctx context.Context, image, platform string) error {
	args := append([]string{
		argRun, "--rm", argNetwork, "container:" + p.HolderName(),
		"--cap-add", "NET_ADMIN", argUser, "0:0", argPlatform, platform,
	}, p.joinUserns()...)
	if _, err := p.Docker.Run(ctx, append(args, image, "redirect"), nil); err != nil {
		return fmt.Errorf("credential proxy redirect: %w", err)
	}
	return nil
}

// ensureNetwork creates the network if it doesn't exist. Only Devsy's own
// default network is labelled as Devsy's.
func (p *Proxy) ensureNetwork(ctx context.Context, network string) error {
	if _, err := p.Docker.Run(ctx, []string{argNetworkCmd, argInspect, network}, nil); err == nil {
		return nil
	}
	args := []string{argNetworkCmd, "create", "--driver", "bridge"}
	if network == DefaultNetwork {
		args = append(args, argLabel, pkgconfig.DockerManagedLabel+"="+pkgconfig.LabelValueTrue)
	}
	_, err := p.Docker.Run(ctx, append(args, network), nil)
	if err != nil && strings.Contains(err.Error(), "already exists") {
		return nil // created concurrently
	}
	return err
}

// ensureHolder starts the holder. It is recreated only when its network or
// host name changes; the proxy goes with it (it shares the holder's network
// namespace), and the dev container is recreated because the holder's ID
// changes.
// holderSettle is how long a new or restarted holder has to keep running
// before it counts as started: one that cannot run its entrypoint stops
// within milliseconds, while `docker start` has already succeeded.
var holderSettle = 500 * time.Millisecond

func (p *Proxy) ensureHolder(ctx context.Context, cfg *Config, image, platform string) error {
	state, err := p.currentHolder(ctx, cfg)
	if err != nil {
		return err
	}
	if state != nil && !state.Running {
		kept, err := p.restartHolder(ctx, state, image)
		if err != nil || kept {
			return err
		}
		state = nil
	}
	if state != nil {
		return nil
	}
	return p.createHolder(ctx, cfg, image, platform)
}

// restartHolder starts a stopped holder. One made from another image that no
// longer runs (e.g. built from a recipe with CRLF line endings) is removed:
// kept is false then, and the caller creates a new one. Its new ID makes the
// dev container be recreated too.
func (p *Proxy) restartHolder(
	ctx context.Context,
	state *containerState,
	image string,
) (kept bool, err error) {
	if _, err := p.Docker.Run(ctx, []string{"start", p.HolderName()}, nil); err != nil {
		return false, fmt.Errorf("credential proxy holder: %w", err)
	}
	running, err := p.holderStaysRunning(ctx)
	if err != nil || running {
		return running, err
	}
	if state.Image == image {
		return false, p.holderStopped(ctx)
	}
	if err := p.Remove(ctx); err != nil {
		return false, fmt.Errorf("credential proxy holder: %w", err)
	}
	return false, nil
}

func (p *Proxy) createHolder(ctx context.Context, cfg *Config, image, platform string) error {
	args := append([]string{
		argRun, "-d", argName, p.HolderName(), argNetwork, cfg.NetworkName(),
		argUser, holderUser, argPlatform, platform,
		argLabel, DigestLabel + "=" + cfg.HolderDigest(),
	}, p.labels(roleHolder)...)
	if cfg.Hostname != "" {
		args = append(args, "--hostname", cfg.Hostname)
	}
	if p.engine.SharedUserNamespace {
		args = append(args, "--userns", "keep-id")
	}
	if _, err := p.Docker.Run(ctx, append(args, image, "holder"), nil); err != nil {
		return fmt.Errorf("credential proxy holder: %w", err)
	}
	running, err := p.holderStaysRunning(ctx)
	if err != nil || running {
		return err
	}
	return p.holderStopped(ctx)
}

// holderStaysRunning reports whether the holder still runs a moment after
// it was started.
func (p *Proxy) holderStaysRunning(ctx context.Context) (bool, error) {
	select {
	case <-ctx.Done():
		return false, ctx.Err()
	case <-time.After(holderSettle):
	}
	state, err := p.inspect(ctx, p.HolderName())
	if err != nil {
		return false, err
	}
	return state != nil && state.Running, nil
}

// holderStopped is the error for a holder that stopped right after it was
// started, with what Docker knows about why.
func (p *Proxy) holderStopped(ctx context.Context) error {
	out, err := p.Docker.Run(ctx, []string{
		argContainer, argInspect, argFormat, "{{.State.ExitCode}}|{{.State.Error}}", p.HolderName(),
	}, nil)
	detail := ""
	if err == nil {
		code, reason, _ := strings.Cut(strings.TrimSpace(out), "|")
		detail = " (exit code " + code
		if reason != "" {
			detail += ": " + reason
		}
		detail += ")"
	}
	return fmt.Errorf(
		"credential proxy holder %s stopped right after it was started%s; `docker logs %s` shows its output",
		p.HolderName(),
		detail,
		p.HolderName(),
	)
}

func (p *Proxy) ensureProxy(ctx context.Context, cfg *Config, image, platform string) error {
	state, err := p.currentProxy(ctx, cfg, image)
	if err != nil {
		return err
	}
	switch {
	case state == nil:
		args := append([]string{
			argRun, "-d", argName, p.ProxyName(),
			argNetwork, "container:" + p.HolderName(),
			argUser, proxyUser, argPlatform, platform,
			"--tmpfs", RunDir + ":" + runDirOptions,
			argLabel, DigestLabel + "=" + cfg.Digest(),
		}, p.labels(roleProxy)...)
		args = append(args, p.joinUserns()...)
		_, err = p.Docker.Run(ctx, append(args, image, "proxy"), nil)
	case !state.Running:
		_, err = p.Docker.Run(ctx, []string{"start", p.ProxyName()}, nil)
	}
	if err != nil {
		return fmt.Errorf("credential proxy: %w", err)
	}
	return nil
}

// currentHolder returns the holder's state, removing a holder (and the
// proxy) with other settings (nil then: it has to be created).
func (p *Proxy) currentHolder(ctx context.Context, cfg *Config) (*containerState, error) {
	state, err := p.inspect(ctx, p.HolderName())
	if err != nil || state == nil || state.Digest == cfg.HolderDigest() {
		return state, err
	}
	if err := p.Remove(ctx); err != nil {
		return nil, fmt.Errorf("credential proxy holder: %w", err)
	}
	return nil, nil
}

// currentProxy returns the proxy's state, removing a proxy that runs another
// configuration or image (nil then: it has to be created).
func (p *Proxy) currentProxy(
	ctx context.Context,
	cfg *Config,
	image string,
) (*containerState, error) {
	state, err := p.inspect(ctx, p.ProxyName())
	if err != nil || state == nil {
		return state, err
	}
	if state.Digest == cfg.Digest() && state.Image == image {
		return state, nil
	}
	if _, err := p.Docker.Run(ctx, []string{argRm, argForce, p.ProxyName()}, nil); err != nil {
		return nil, err
	}
	return nil, nil
}

// writeFiles writes each file into the proxy's tmpfs (temporary file, then
// rename), the content on stdin so it never appears on a command line. The
// ready marker comes last: the proxy starts Envoy only then.
func (p *Proxy) writeFiles(ctx context.Context, files map[string]string) error {
	paths := make([]string, 0, len(files))
	for path := range files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	write := func(path, content string) error {
		_, err := p.Docker.Run(ctx, []string{
			argExec, "-i", p.ProxyName(), "sh", "-c",
			`umask 077 && mkdir -p "$(dirname "$1")" && cat >"$1.tmp" && mv "$1.tmp" "$1"`,
			"sh", path,
		}, strings.NewReader(content))
		if err != nil {
			return fmt.Errorf("credential proxy: write %s: %w", path, err)
		}
		return nil
	}
	for _, path := range paths {
		if err := write(path, files[path]); err != nil {
			return err
		}
	}
	if _, ok := files[envoyConfigFile]; ok {
		return write(readyFile, "")
	}
	return nil
}

func (p *Proxy) ready(ctx context.Context) bool {
	_, err := p.Docker.Run(ctx, []string{argExec, p.ProxyName(), "test", "-f", readyFile}, nil)
	return err == nil
}

// listening: Envoy's port on 127.0.0.1 in /proc/net/tcp (state 0A = LISTEN).
func (p *Proxy) listening(ctx context.Context) bool {
	pattern := fmt.Sprintf("0100007F:%04X 00000000:0000 0A", ListenPort)
	_, err := p.Docker.Run(
		ctx,
		[]string{argExec, p.ProxyName(), "grep", "-q", pattern, "/proc/net/tcp"},
		nil,
	)
	return err == nil
}

func (p *Proxy) waitListening(ctx context.Context) error {
	deadline := time.Now().Add(30 * time.Second)
	for {
		if p.listening(ctx) {
			return nil
		}
		if time.Now().After(deadline) {
			logs, _ := p.Docker.Run(ctx, []string{"logs", "--tail", "20", p.ProxyName()}, nil)
			return fmt.Errorf(
				"credential proxy didn't start listening: %s",
				strings.TrimSpace(logs),
			)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// State of a container: "" when it doesn't exist.
type containerState struct {
	ID      string
	Running bool
	Image   string
	Digest  string
}

func (p *Proxy) inspect(ctx context.Context, name string) (*containerState, error) {
	out, err := p.Docker.Run(ctx, []string{
		argContainer,
		argInspect,
		argFormat,
		"{{.Id}}|{{.State.Running}}|{{.Config.Image}}|{{index .Config.Labels \"" + DigestLabel + "\"}}",
		name,
	}, nil)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "no such") {
			return nil, nil
		}
		return nil, err
	}
	parts := strings.SplitN(strings.TrimSpace(out), "|", 4)
	if len(parts) != 4 {
		return nil, fmt.Errorf("inspect %s: unexpected output %q", name, out)
	}
	return &containerState{
		ID: parts[0], Running: parts[1] == "true", Image: parts[2], Digest: parts[3],
	}, nil
}

func (p *Proxy) labels(role string) []string {
	return []string{
		argLabel, pkgconfig.DockerManagedLabel + "=" + pkgconfig.LabelValueTrue,
		argLabel, WorkspaceLabel + "=" + p.WorkspaceID,
		argLabel, RoleLabel + "=" + role,
	}
}

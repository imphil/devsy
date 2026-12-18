package agentworkspace

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/devsy-org/devsy/pkg/agent/tunnel"
	"github.com/devsy-org/devsy/pkg/agent/tunnelserver"
	"github.com/devsy-org/devsy/pkg/provider"
	"github.com/devsy-org/devsy/pkg/status"
)

type recordingReporter struct{ events []status.Event }

func (r *recordingReporter) Report(e status.Event) { r.events = append(r.events, e) }

// The nested agent in the bootstrap container reports its phases to the
// bootstrap hop's tunnel server; they must reach the reporter that relays
// them upstream, or the CLI sees no progress until configuring_workspace.
func TestNestedUpServerForwardsStatus(t *testing.T) {
	reporter := &recordingReporter{}
	server := tunnelserver.New(nestedUpServerOptions(runNestedWorkspaceUpParams{
		reporter: reporter,
	})...)

	_, err := server.Status(context.Background(), &tunnel.StatusUpdate{
		Phase: string(status.PhaseCloningRepository),
		State: string(status.StateStarted),
	})
	if err != nil {
		t.Fatalf("Status: %v", err)
	}

	if len(reporter.events) != 1 {
		t.Fatalf("got %d events, want 1", len(reporter.events))
	}
	got := reporter.events[0]
	if got.Phase != status.PhaseCloningRepository || got.State != status.StateStarted {
		t.Fatalf("got %+v", got)
	}
}

func TestParseContainerID(t *testing.T) {
	const id = "4a34e7b78f4471f95fbf3b19306b3b7d04cdec624157ddfde08237e094101b9a"
	for name, tc := range map[string]struct {
		output  string
		want    string
		wantErr bool
	}{
		"plain":        {output: id + "\n", want: id},
		"windows":      {output: id + "\r\n", want: id},
		"empty":        {output: "\n", wantErr: true},
		"pull message": {output: "Unable to find image 'docker:27-cli' locally\n", wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := parseContainerID(tc.output)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestBootstrapImage(t *testing.T) {
	image := bootstrapImage()
	if !regexp.MustCompile(`^devsy-volume-bootstrap:[0-9a-f]{12}$`).MatchString(image) {
		t.Fatalf("unexpected image tag %q", image)
	}
	if image != bootstrapImage() {
		t.Fatal("tag must be stable for the same Dockerfile")
	}
	// The base is pinned by digest, like everything else we download.
	if !regexp.MustCompile(`(?m)^FROM \S+@sha256:[0-9a-f]{64}$`).MatchString(bootstrapDockerfile) {
		t.Fatalf("base image not pinned by digest:\n%s", bootstrapDockerfile)
	}
}

func TestLastLines(t *testing.T) {
	if got := lastLines("a\nb\nc\n", 2); got != "b\nc" {
		t.Fatalf("got %q", got)
	}
	if got := lastLines("a", 5); got != "a" {
		t.Fatalf("got %q", got)
	}
}

func TestPublishedBootstrapImage(t *testing.T) {
	// The release workflow tags the image with the first 12 hex digits of
	// sha256(bootstrap.Dockerfile) with LF line endings; the embedded recipe
	// must be that file, also in a checkout with CRLF (Windows).
	file, err := os.ReadFile("bootstrap.Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(bootstrapDockerfile, "\r") {
		t.Fatal("the embedded recipe contains a carriage return")
	}
	sum := sha256.Sum256(bytes.ReplaceAll(file, []byte("\r"), nil))
	tag := hex.EncodeToString(sum[:])[:12]
	if bootstrapImageTag() != tag {
		t.Fatalf("tag %s, want %s", bootstrapImageTag(), tag)
	}
	image := publishedBootstrapImage()
	if !regexp.MustCompile(`^ghcr\.io/[a-z0-9-]+/devsy-volume-bootstrap:[0-9a-f]{12}$`).
		MatchString(image) {
		t.Fatalf("unexpected published image %q", image)
	}
	if !strings.HasSuffix(image, ":"+tag) {
		t.Fatalf("published image %q does not carry tag %s", image, tag)
	}
}

// Podman's engine socket, as the engine reports it, goes into the container,
// and the nested agent uses podman-remote with it.
func TestResolveBootstrapEnginePodman(t *testing.T) {
	podman := t.TempDir() + "/podman"
	script := "#!/bin/sh\necho unix:///run/user/501/podman/podman.sock\n"
	//nolint:gosec // test script needs the exec bit
	if err := os.WriteFile(podman, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	info := &provider.AgentWorkspaceInfo{}
	info.Agent.Docker.Runtime = "podman"
	engine, err := resolveBootstrapEngine(context.Background(), info, podman, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := "--mount type=bind,source=/run/user/501/podman/podman.sock," +
		"target=/run/podman/podman.sock --security-opt label=disable"
	if got := strings.Join(engine.runArgs, " "); got != want {
		t.Errorf("run args = %q, want %q", got, want)
	}

	nested := &provider.AgentWorkspaceInfo{}
	nested.Agent.Docker.Path = `C:\Program Files\RedHat\Podman\podman.exe`
	nested.Agent.Docker.Env = map[string]string{"DOCKER_HOST": "npipe://x"}
	engine.applyToNested(nested)
	wantEnv := map[string]string{"CONTAINER_HOST": "unix:///run/podman/podman.sock"}
	if nested.Agent.Docker.Path != "podman-remote" ||
		!maps.Equal(nested.Agent.Docker.Env, wantEnv) {
		t.Errorf("nested agent: %+v", nested.Agent.Docker)
	}
}

// Docker keeps its socket, and the nested agent its CLI.
func TestResolveBootstrapEngineDocker(t *testing.T) {
	info := &provider.AgentWorkspaceInfo{}
	info.Agent.Docker.Runtime = "docker"
	engine, err := resolveBootstrapEngine(context.Background(), info, "docker", nil)
	if err != nil || engine.podman ||
		!strings.Contains(strings.Join(engine.runArgs, " "), "/var/run/docker.sock") {
		t.Errorf("docker: %+v, %v", engine, err)
	}
}

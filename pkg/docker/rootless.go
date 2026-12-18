package docker

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// probeRootlessPodman reports whether the podman daemon reachable via build is
// running rootless. If the probe succeeds, ok is true and rootless indicates
// whether the daemon is rootless. If the probe fails, ok is false and rootless is false.
// RootlessPodman reports whether the engine is rootless Podman; ok is false
// when it could not be asked.
func (r *DockerHelper) RootlessPodman(ctx context.Context) (rootless, ok bool) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return probeRootlessPodman(cctx, r.buildCmd)
}

func probeRootlessPodman(
	ctx context.Context,
	build func(context.Context, ...string) *exec.Cmd,
) (rootless bool, ok bool) {
	out, err := build(ctx, "info", "--format", "{{.Host.Security.Rootless}}").Output()
	if err != nil {
		return false, false
	}
	return strings.TrimSpace(string(out)) == "true", true
}

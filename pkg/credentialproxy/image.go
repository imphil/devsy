package credentialproxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	pkgconfig "github.com/devsy-org/devsy/pkg/config"
	"github.com/devsy-org/devsy/pkg/log"
)

// imageFiles is the recipe of the proxy image. The release workflow builds and
// publishes it for amd64 and arm64 under the same tag (see ImageTag).
//
//go:embed image/Dockerfile image/entrypoint.sh image/swap.lua
var imageFiles embed.FS

// imageFileNames are hashed in this order, as the release workflow does:
// cat Dockerfile entrypoint.sh swap.lua | sha256sum.
var imageFileNames = []string{"Dockerfile", "entrypoint.sh", "swap.lua"}

// recipeFile returns an embedded image file with LF line endings. A Windows
// checkout may have converted them to CRLF: the tag would then differ from
// the published image's, and the locally built entrypoint would not run
// under /bin/sh.
func recipeFile(name string) ([]byte, error) {
	data, err := imageFiles.ReadFile("image/" + name)
	if err != nil {
		return nil, err
	}
	return lf(data), nil
}

func lf(data []byte) []byte {
	return bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
}

// ImageRepository names the proxy image, locally and on ghcr.io.
const ImageRepository = "devsy-credential-proxy"

// ImageTag identifies the recipe: the first 12 hex digits of the SHA-256 of
// the image files, concatenated in imageFileNames order.
func ImageTag() string {
	hash := sha256.New()
	for _, name := range imageFileNames {
		data, err := recipeFile(name)
		if err != nil {
			panic(err) // embedded at build time
		}
		hash.Write(data)
	}
	return hex.EncodeToString(hash.Sum(nil))[:12]
}

// Image is the local name of the proxy image.
func Image() string {
	return ImageRepository + ":" + ImageTag()
}

// PublishedImage is where the release workflow of ReleaseRepo publishes the
// image, e.g. ghcr.io/imphil/devsy-credential-proxy:<tag>.
func PublishedImage() string {
	owner, _, _ := strings.Cut(pkgconfig.ReleaseRepo(), "/")
	return "ghcr.io/" + strings.ToLower(owner) + "/" + ImageRepository + ":" + ImageTag()
}

// engineInfo is the part of Docker's and Podman's info that EngineInfo reads.
type engineInfo struct {
	Architecture string
	Host         engineHost
}

type engineHost struct {
	Arch     string
	Security engineSecurity
}

type engineSecurity struct {
	Rootless bool
}

// Engine is what the proxy needs to know about the container engine.
type Engine struct {
	// Arch is the engine's architecture as a platform suffix (amd64, arm64).
	// The proxy containers always run natively, whatever platform the dev
	// container uses (an x86 dev container under emulation on Apple Silicon
	// still gets an arm64 proxy).
	Arch string
	// SharedUserNamespace is set for rootless Podman: see
	// provider.CredentialProxy.SharedUserNamespace.
	SharedUserNamespace bool
}

// EngineInfo asks the engine with one query that Docker and Podman both
// answer. Docker's info has Architecture (x86_64); Podman's has host.arch
// (amd64) and host.security.rootless. encoding/json matches the keys
// regardless of case.
func EngineInfo(ctx context.Context, docker Runner) (Engine, error) {
	out, err := docker.Run(ctx, []string{"info", argFormat, "{{json .}}"}, nil)
	if err != nil {
		return Engine{}, fmt.Errorf("container engine: %w", err)
	}
	var info engineInfo
	if err := json.Unmarshal([]byte(out), &info); err != nil {
		return Engine{}, fmt.Errorf("container engine: %w", err)
	}
	arch := info.Host.Arch
	if arch == "" {
		arch = info.Architecture
	}
	switch arch {
	case "x86_64":
		arch = "amd64"
	case "aarch64":
		arch = "arm64"
	}
	if arch == "" {
		return Engine{}, fmt.Errorf("container engine: no architecture in its info")
	}
	return Engine{Arch: arch, SharedUserNamespace: info.Host.Security.Rootless}, nil
}

// EnsureImage makes the proxy image available for the engine's architecture:
// already there, downloaded from the release's registry, or built from the
// embedded recipe as a last resort (needs the base image registry and the
// Ubuntu package mirror).
func EnsureImage(ctx context.Context, docker Runner, arch string) (string, error) {
	image := Image()
	if localImageMatches(ctx, docker, image, arch) {
		return image, nil
	}
	err := pullImage(ctx, docker, image, arch)
	if err == nil {
		return image, nil
	}
	log.Debugf("credential proxy image %s not downloaded, building it: %v", PublishedImage(), err)
	return image, buildImage(ctx, docker, image, arch)
}

func localImageMatches(ctx context.Context, docker Runner, image, arch string) bool {
	out, err := docker.Run(
		ctx,
		[]string{argImage, argInspect, argFormat, "{{.Architecture}}", image},
		nil,
	)
	return err == nil && strings.TrimSpace(out) == arch
}

func pullImage(ctx context.Context, docker Runner, image, arch string) error {
	published := PublishedImage()
	if _, err := docker.Run(
		ctx,
		[]string{"pull", argPlatform, "linux/" + arch, published},
		nil,
	); err != nil {
		return err
	}
	_, err := docker.Run(ctx, []string{"tag", published, image}, nil)
	return err
}

func buildImage(ctx context.Context, docker Runner, image, arch string) error {
	dir, err := os.MkdirTemp("", "devsy-credential-proxy-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	for _, name := range imageFileNames {
		data, err := recipeFile(name)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			return err
		}
	}
	args := []string{
		"build", argPlatform, "linux/" + arch, "--tag", image,
		argLabel, pkgconfig.DockerManagedLabel + "=" + pkgconfig.LabelValueTrue,
		dir,
	}
	if _, err := docker.Run(ctx, args, nil); err != nil {
		return fmt.Errorf("build %s: %w", image, err)
	}
	return nil
}

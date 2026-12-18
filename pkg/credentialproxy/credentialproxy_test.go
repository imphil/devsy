package credentialproxy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/suite"
	"gopkg.in/yaml.v3"
)

const (
	testPlaceholder           = "sh_placeholder_github_ibm_com"
	testGitHubCredential      = "SH_GITHUB"      //nolint:gosec // a secret's name
	testArtifactoryCredential = "SH_ARTIFACTORY" //nolint:gosec // a secret's name
	testBearer                = "Bearer x"
	testHostname              = "ws-1.devsy.ibm.com"
	testSharedNetwork         = "electric-vapor-network"
	testInit                  = "--init"
	testBasic                 = "Basic abc"
)

type sdsSecret struct {
	InlineString string `yaml:"inline_string"`
}

type sdsGenericSecret struct {
	Secret sdsSecret `yaml:"secret"`
}

type sdsResource struct {
	Name          string           `yaml:"name"`
	GenericSecret sdsGenericSecret `yaml:"generic_secret"`
}

type sdsDocument struct {
	Resources []sdsResource `yaml:"resources"`
}

type testPKI struct {
	caPEM string
	ca    *x509.Certificate
	caKey *ecdsa.PrivateKey
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	return &testPKI{caPEM: pemBlock("CERTIFICATE", der), ca: ca, caKey: key}
}

func pemBlock(kind string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
}

// leaf returns a certificate and key for host.
func (p *testPKI) leaf(t *testing.T, host string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, p.ca, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pemBlock("CERTIFICATE", der), pemBlock("EC PRIVATE KEY", keyDER)
}

func (p *testPKI) config(t *testing.T, hosts ...string) *Config {
	t.Helper()
	cfg := &Config{CA: p.caPEM}
	for _, host := range hosts {
		cert, key := p.leaf(t, host)
		credential := testGitHubCredential
		if strings.Contains(host, "artifactory") {
			credential = testArtifactoryCredential
		}
		cfg.Hosts = append(cfg.Hosts, Host{
			Name: host, Placeholder: testPlaceholder + "_" + strings.Split(host, ".")[0],
			Certificate: cert, Key: key, Credential: credential,
		})
	}
	return cfg
}

type ConfigSuite struct {
	suite.Suite
	pki *testPKI
}

func TestConfigSuite(t *testing.T) {
	suite.Run(t, new(ConfigSuite))
}

func (s *ConfigSuite) SetupSuite() {
	s.pki = newTestPKI(s.T())
}

func (s *ConfigSuite) TestValid() {
	cfg := s.pki.config(
		s.T(),
		"github.ibm.com",
		"eu.artifactory.swg-devops.com",
		"na.artifactory.swg-devops.com",
	)
	s.Require().NoError(cfg.Validate())
	s.Equal([]string{testArtifactoryCredential, testGitHubCredential}, cfg.Credentials())
}

func (s *ConfigSuite) TestRejects() {
	cases := map[string]func(*Config){
		"no hosts":             func(c *Config) { c.Hosts = nil },
		"no CA":                func(c *Config) { c.CA = "" },
		"bad host name":        func(c *Config) { c.Hosts[0].Name = "GitHub" },
		"short placeholder":    func(c *Config) { c.Hosts[0].Placeholder = "abc" },
		"quote in placeholder": func(c *Config) { c.Hosts[0].Placeholder = `abcdefgh"` },
		"bad credential":       func(c *Config) { c.Hosts[0].Credential = "../x" },
		"key mismatch": func(c *Config) {
			_, otherKey := s.pki.leaf(s.T(), "github.ibm.com")
			c.Hosts[0].Key = otherKey
		},
		"certificate for another host": func(c *Config) {
			c.Hosts[0].Certificate, c.Hosts[0].Key = s.pki.leaf(s.T(), "other.example.com")
		},
		"duplicate host": func(c *Config) { c.Hosts = append(c.Hosts, c.Hosts[0]) },
		"host network":   func(c *Config) { c.Network = "host" },
		"container network": func(c *Config) {
			c.Network = "container:x"
		},
		"hostname with underscore": func(c *Config) { c.Hostname = "ws_1.ibm.com" },
		"hostname too long": func(c *Config) {
			c.Hostname = strings.Repeat("a", 60) + ".ibm.com"
		},
	}
	for name, mutate := range cases {
		s.Run(name, func() {
			cfg := s.pki.config(s.T(), "github.ibm.com")
			mutate(cfg)
			s.Error(cfg.Validate())
		})
	}
}

func (s *ConfigSuite) TestDigestIgnoresNothingButCredentials() {
	cfg := s.pki.config(s.T(), "github.ibm.com")
	digest := cfg.Digest()
	cfg.Hosts[0].Placeholder += "x"
	s.NotEqual(digest, cfg.Digest())
}

func (s *ConfigSuite) TestRenderEnvoyConfig() {
	cfg := s.pki.config(s.T(), "github.ibm.com", "eu.artifactory.swg-devops.com")
	rendered, err := RenderEnvoyConfig(cfg)
	s.Require().NoError(err)

	var doc map[string]any
	s.Require().NoError(yaml.Unmarshal([]byte(rendered), &doc), rendered)
	s.Contains(rendered, "address: 127.0.0.1")
	s.Contains(rendered, `server_names: ["github.ibm.com"]`)
	s.Contains(rendered, `placeholder: "`+testPlaceholder+`_github"`)
	s.Contains(rendered, `path: "/run/credential-proxy/credentials/SH_ARTIFACTORY.yaml"`)
	s.Contains(rendered, "type: ORIGINAL_DST")
	s.NotContains(rendered, "\nadmin:")
	s.NotContains(rendered, "PRIVATE KEY")
}

func (s *ConfigSuite) TestCredentialDocumentQuotes() {
	doc := credentialDocument(testGitHubCredential, `Basic a"b\c`)
	var parsed sdsDocument
	s.Require().NoError(yaml.Unmarshal([]byte(doc), &parsed))
	s.Equal(`Basic a"b\c`, parsed.Resources[0].GenericSecret.Secret.InlineString)
}

func (s *ConfigSuite) TestCredentialFilesNeedEveryValue() {
	cfg := s.pki.config(s.T(), "github.ibm.com", "eu.artifactory.swg-devops.com")
	_, err := credentialFiles(cfg, map[string]string{testGitHubCredential: testBearer})
	s.Error(err)
	files, err := credentialFiles(
		cfg,
		map[string]string{testGitHubCredential: testBearer, testArtifactoryCredential: "Bearer y"},
	)
	s.Require().NoError(err)
	s.Len(files, 2)
}

// One query for both engines: Docker answers Architecture, Podman host.arch
// and host.security.rootless.
func TestEngineInfo(t *testing.T) {
	for answer, want := range map[string]Engine{
		`{"Architecture":"x86_64","OSType":"linux"}`:                     {Arch: "amd64"},
		`{"Architecture":"aarch64","SecurityOptions":["name=rootless"]}`: {Arch: "arm64"},
		`{"host":{"arch":"amd64","security":{"rootless":true}}}`: {
			Arch: "amd64", SharedUserNamespace: true,
		},
		`{"host":{"arch":"arm64","security":{"rootless":false}}}`: {Arch: "arm64"},
	} {
		docker := &fakeDocker{answer: func(args []string) (string, error) {
			if strings.Join(args, " ") != "info --format {{json .}}" {
				return "", fmt.Errorf("unexpected %v", args)
			}
			return answer, nil
		}}
		got, err := EngineInfo(context.Background(), docker)
		if err != nil || got != want {
			t.Errorf("%s: got %+v, %v; want %+v", answer, got, err, want)
		}
	}
}

func TestImageTagIsStable(t *testing.T) {
	tag := ImageTag()
	if len(tag) != 12 || tag != ImageTag() {
		t.Fatalf("unexpected tag %q", tag)
	}
	if !strings.HasSuffix(PublishedImage(), "/"+ImageRepository+":"+ImageTag()) {
		t.Fatalf("unexpected published image %q", PublishedImage())
	}
}

// The tag is what the release workflow computes from the LF files (cat ... |
// sha256sum), also when this checkout has CRLF line endings (Windows).
func TestImageTagMatchesReleaseWorkflow(t *testing.T) {
	hash := sha256.New()
	for _, name := range imageFileNames {
		// The recipe files next to this test, not user input.
		data, err := os.ReadFile(filepath.Join("image", name)) //nolint:gosec
		if err != nil {
			t.Fatal(err)
		}
		hash.Write(bytes.ReplaceAll(data, []byte("\r"), nil))
	}
	if want := hex.EncodeToString(hash.Sum(nil))[:12]; ImageTag() != want {
		t.Fatalf("ImageTag() = %s, release workflow computes %s", ImageTag(), want)
	}
}

func TestRecipeFilesHaveLFLineEndings(t *testing.T) {
	if got := string(lf([]byte("#!/bin/sh\r\nset -eu\r\n"))); got != "#!/bin/sh\nset -eu\n" {
		t.Fatalf("lf: got %q", got)
	}
	for _, name := range imageFileNames {
		data, err := recipeFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.ContainsRune(data, '\r') {
			t.Fatalf("%s contains a carriage return", name)
		}
	}
}

type RunArgsSuite struct{ suite.Suite }

func TestRunArgsSuite(t *testing.T) {
	suite.Run(t, new(RunArgsSuite))
}

func (s *RunArgsSuite) TestDropsNamespaceOptions() {
	kept, ignored := SplitRunArgs([]string{
		"--cap-add=SYS_PTRACE",
		argNetwork, testSharedNetwork,
		"--network-alias=ws",
		"--hostname", "dev.ibm.com",
		"-P",
		"-p8080:80",
		"-p", "9090:90",
		"--add-host=a:1.2.3.4",
		testInit,
		"-e", "A=1",
	}, false)
	s.Equal([]string{"--cap-add=SYS_PTRACE", testInit, "-e", "A=1"}, kept)
	s.Equal([]string{
		"--network " + testSharedNetwork, "--network-alias=ws", "--hostname dev.ibm.com",
		"-P", "-p8080:80", "-p 9090:90", "--add-host=a:1.2.3.4",
	}, ignored)
}

func (s *RunArgsSuite) TestDropsUserNamespaceOptionsWhenShared() {
	args := []string{"--userns=keep-id:uid=1000", "--uidmap", "0:1:1", "--uts=host", testInit}
	kept, ignored := SplitRunArgs(args, true)
	s.Equal([]string{testInit}, kept)
	s.Equal([]string{"--userns=keep-id:uid=1000", "--uidmap 0:1:1", "--uts=host"}, ignored)

	kept, ignored = SplitRunArgs(args, false)
	s.Equal(args, kept)
	s.Empty(ignored)
}

func (s *RunArgsSuite) TestKeepsEverythingElse() {
	args := []string{"--privileged", "--shm-size=1g", "--device", "/dev/fuse", "-v", "a:/b"}
	kept, ignored := SplitRunArgs(args, false)
	s.Equal(args, kept)
	s.Empty(ignored)
}

func (s *RunArgsSuite) TestTrailingFlagWithoutValue() {
	kept, ignored := SplitRunArgs([]string{testInit, "--network"}, false)
	s.Equal([]string{testInit}, kept)
	s.Equal([]string{argNetwork}, ignored)
}

// fakeDocker records commands and answers from a table keyed by the
// command's first words.
type fakeDocker struct {
	calls   [][]string
	stdin   map[string]string
	answer  func(args []string) (string, error)
	missing map[string]bool
	// stopped containers are not running; exits ones stop right after every
	// start (a broken entrypoint). images overrides a container's image.
	stopped map[string]bool
	exits   map[string]bool
	images  map[string]string
	// info is the engine's answer to info (Docker on arm64 by default).
	info string
}

func (f *fakeDocker) Run(_ context.Context, args []string, stdin io.Reader) (string, error) {
	f.calls = append(f.calls, args)
	if stdin != nil {
		data, _ := io.ReadAll(stdin)
		f.stdin[args[len(args)-1]] = string(data)
	}
	return f.answer(args)
}

func (f *fakeDocker) commands() []string {
	var out []string
	for _, call := range f.calls {
		out = append(out, strings.Join(call, " "))
	}
	return out
}

type ProxySuite struct {
	suite.Suite
	pki *testPKI
}

func TestProxySuite(t *testing.T) {
	suite.Run(t, new(ProxySuite))
}

func (s *ProxySuite) SetupSuite() {
	s.pki = newTestPKI(s.T())
	holderSettle = 0
}

func (s *ProxySuite) TestEnsureFromScratch() {
	cfg := s.pki.config(s.T(), "github.ibm.com")
	cfg.Network = testSharedNetwork
	cfg.Hostname = testHostname
	docker := s.newWorld(cfg)
	proxy := &Proxy{Docker: docker, WorkspaceID: "ws"}
	started, err := proxy.Ensure(
		context.Background(),
		cfg,
		map[string]string{testGitHubCredential: testBasic},
	)
	s.Require().NoError(err)
	s.Equal(Started{Holder: "id-devsy-ws-holder"}, started)

	commands := strings.Join(docker.commands(), "\n")
	s.Contains(commands, "network inspect "+testSharedNetwork)
	s.Contains(commands, "run -d --name devsy-ws-holder --network "+testSharedNetwork)
	s.Contains(commands, "--hostname "+testHostname)
	s.Contains(commands, "--platform linux/arm64")
	s.Contains(
		commands,
		"run -d --name devsy-ws-proxy --network container:devsy-ws-holder --user 101:101",
	)
	s.Contains(commands, "--tmpfs /run/credential-proxy:mode=1777")
	s.Contains(commands, "run --rm --network container:devsy-ws-holder --cap-add NET_ADMIN")
	s.NotContains(commands, testBasic, "credentials only on stdin")

	s.Contains(docker.stdin["/run/credential-proxy/credentials/SH_GITHUB.yaml"], `"`+testBasic+`"`)
	s.Contains(docker.stdin, "/run/credential-proxy/ready")
	// The ready marker is written after everything else.
	last := docker.calls[0]
	for _, call := range docker.calls {
		if call[0] == "exec" && call[1] == "-i" {
			last = call
		}
	}
	s.Equal("/run/credential-proxy/ready", last[len(last)-1])
}

// Rootless Podman: the holder runs with keep-id, and the proxy and the
// redirect join its user namespace.
func (s *ProxySuite) TestEnsureSharesUserNamespaceUnderRootlessPodman() {
	cfg := s.pki.config(s.T(), "github.ibm.com")
	docker := s.newWorld(cfg)
	docker.info = `{"host":{"arch":"amd64","security":{"rootless":true}}}`
	proxy := &Proxy{Docker: docker, WorkspaceID: "ws"}
	started, err := proxy.Ensure(
		context.Background(),
		cfg,
		map[string]string{testGitHubCredential: testBasic},
	)
	s.Require().NoError(err)
	s.Equal(Started{Holder: "id-devsy-ws-holder", SharedUserNamespace: true}, started)

	var holder, proxyRun, redirect string
	for _, call := range docker.calls {
		line := strings.Join(call, " ")
		switch {
		case strings.HasSuffix(line, " holder"):
			holder = line
		case strings.HasSuffix(line, " proxy"):
			proxyRun = line
		case strings.HasSuffix(line, " redirect"):
			redirect = line
		}
	}
	s.Contains(holder, "--userns keep-id")
	s.Contains(holder, "--platform linux/amd64")
	s.Contains(proxyRun, "--userns container:devsy-ws-holder")
	s.Contains(redirect, "--userns container:devsy-ws-holder")
}

func (s *ProxySuite) TestEnsureRecreatesProxyOnNewConfiguration() {
	docker := s.newWorld(s.pki.config(s.T(), "github.ibm.com"))
	docker.missing = map[string]bool{}
	proxy := &Proxy{Docker: docker, WorkspaceID: "ws"}
	cfg := s.pki.config(s.T(), "github.ibm.com", "eu.artifactory.swg-devops.com")
	_, err := proxy.Ensure(context.Background(), cfg, map[string]string{
		testGitHubCredential: testBasic, testArtifactoryCredential: testBearer,
	})
	s.Require().NoError(err)
	commands := strings.Join(docker.commands(), "\n")
	s.Contains(commands, "rm --force devsy-ws-proxy")
	s.NotContains(commands, "rm --force devsy-ws-holder", "the holder's settings didn't change")
}

func (s *ProxySuite) TestEnsureRecreatesHolderOnNewHostname() {
	docker := s.newWorld(s.pki.config(s.T(), "github.ibm.com"))
	docker.missing = map[string]bool{}
	proxy := &Proxy{Docker: docker, WorkspaceID: "ws"}
	cfg := s.pki.config(s.T(), "github.ibm.com")
	cfg.Hostname = testHostname
	_, err := proxy.Ensure(context.Background(), cfg, map[string]string{
		testGitHubCredential: testBasic,
	})
	s.Require().NoError(err)
	commands := strings.Join(docker.commands(), "\n")
	s.Contains(commands, "rm --force devsy-ws-proxy\n")
	s.Contains(commands, "rm --force devsy-ws-holder\n")
	s.Contains(commands, "--hostname "+testHostname)
}

func (s *ProxySuite) TestEnsureReplacesStoppedHolderOfAnotherImage() {
	cfg := s.pki.config(s.T(), "github.ibm.com")
	docker := s.newWorld(cfg)
	docker.missing = map[string]bool{}
	// Built from a broken recipe: it stops whenever it is started.
	docker.stopped["devsy-ws-holder"] = true
	docker.exits["devsy-ws-holder"] = true
	docker.images["devsy-ws-holder"] = ImageRepository + ":broken"
	docker.answer = healOnRun(docker, docker.answer)
	proxy := &Proxy{Docker: docker, WorkspaceID: "ws"}
	_, err := proxy.Ensure(context.Background(), cfg, map[string]string{
		testGitHubCredential: testBasic,
	})
	s.Require().NoError(err)
	commands := strings.Join(docker.commands(), "\n")
	s.Contains(commands, "start devsy-ws-holder")
	s.Contains(commands, "rm --force devsy-ws-holder\n")
	s.Contains(commands, "run -d --name devsy-ws-holder")
}

func (s *ProxySuite) TestEnsureReportsHolderThatStops() {
	cfg := s.pki.config(s.T(), "github.ibm.com")
	docker := s.newWorld(cfg)
	docker.exits["devsy-ws-holder"] = true
	proxy := &Proxy{Docker: docker, WorkspaceID: "ws"}
	_, err := proxy.Ensure(context.Background(), cfg, map[string]string{
		testGitHubCredential: testBasic,
	})
	s.Require().Error(err)
	s.Contains(err.Error(), "devsy-ws-holder stopped right after it was started (exit code 2)")
	s.NotContains(strings.Join(docker.commands(), "\n"), "run -d --name devsy-ws-proxy",
		"no proxy without a running holder")
}

func (s *ProxySuite) TestSyncNeedsRunningProxy() {
	docker := s.newWorld(s.pki.config(s.T(), "github.ibm.com"))
	proxy := &Proxy{Docker: docker, WorkspaceID: "ws"}
	err := proxy.Sync(
		context.Background(),
		s.pki.config(s.T(), "github.ibm.com"),
		map[string]string{testGitHubCredential: "x"},
	)
	s.ErrorIs(err, ErrNotRunning)
}

func (s *ProxySuite) TestRemoveWithoutProxyDoesNothing() {
	docker := s.newWorld(s.pki.config(s.T(), "github.ibm.com"))
	proxy := &Proxy{Docker: docker, WorkspaceID: "ws"}
	s.Require().NoError(proxy.Remove(context.Background()))
	for _, call := range docker.calls {
		s.NotEqual("rm", call[0])
	}
}

// newWorld simulates an engine with nothing of the workspace yet. Existing
// containers (once missing is cleared) run cfg.
func (s *ProxySuite) newWorld(cfg *Config) *fakeDocker {
	f := &fakeDocker{
		stdin: map[string]string{},
		missing: map[string]bool{
			"devsy-ws-holder": true, "devsy-ws-proxy": true,
		},
		stopped: map[string]bool{}, exits: map[string]bool{}, images: map[string]string{},
	}
	digests := map[string]string{
		"devsy-ws-holder": cfg.HolderDigest(), "devsy-ws-proxy": cfg.Digest(),
	}
	f.answer = func(args []string) (string, error) {
		switch args[0] {
		case "info":
			if f.info != "" {
				return f.info, nil
			}
			return `{"Architecture":"aarch64"}`, nil
		case argImage:
			return "arm64\n", nil
		case argContainer:
			name := args[len(args)-1]
			if strings.Contains(strings.Join(args, " "), "{{.State.ExitCode}}") {
				return "2|\n", nil
			}
			return f.inspect(name, digests[name])
		case argRun:
			f.created(args)
		case "start":
			name := args[len(args)-1]
			f.stopped[name] = f.exits[name]
		case argRm:
			name := args[len(args)-1]
			f.missing[name] = true
			delete(f.images, name)
		}
		return "", nil
	}
	return f
}

func (f *fakeDocker) inspect(name, digest string) (string, error) {
	if f.missing[name] {
		return "", errors.New("Error: No such container: " + name)
	}
	image := Image()
	if f.images[name] != "" {
		image = f.images[name]
	}
	running := "true"
	if f.stopped[name] {
		running = "false"
	}
	return "id-" + name + "|" + running + "|" + image + "|" + digest + "\n", nil
}

func (f *fakeDocker) created(args []string) {
	for i, arg := range args {
		if arg == argName && i+1 < len(args) {
			delete(f.missing, args[i+1])
			f.stopped[args[i+1]] = f.exits[args[i+1]]
		}
	}
}

// healOnRun makes containers created by `docker run` (the current image)
// run normally.
func healOnRun(
	f *fakeDocker,
	next func([]string) (string, error),
) func([]string) (string, error) {
	return func(args []string) (string, error) {
		if args[0] == argRun {
			for i, arg := range args {
				if arg == argName && i+1 < len(args) {
					f.exits[args[i+1]] = false
				}
			}
		}
		return next(args)
	}
}

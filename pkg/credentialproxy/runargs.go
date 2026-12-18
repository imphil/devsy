package credentialproxy

import (
	"slices"
	"strings"
)

// Docker refuses these together with --network container:<holder>: they
// belong to the container that owns the network namespace. The network and
// host name come from the proxy configuration instead.
var (
	ignoredFlagsWithValue = []string{
		"--network", "--net", "--network-alias", "--net-alias",
		"-p", "--publish", "--expose",
		"-h", "--hostname", "--dns", "--dns-search", "--dns-option", "--dns-opt",
		"--add-host", "--mac-address", "--link", "--ip", "--ip6", "--link-local-ip",
	}
	ignoredBoolFlags = []string{"-P", "--publish-all"}
	// With a shared user namespace (rootless Podman), the user namespace and
	// the host name's UTS namespace are the holder's as well.
	ignoredUsernsFlags = []string{
		"--userns", "--uidmap", "--gidmap", "--subuidname", "--subgidname", "--uts",
	}
)

// SplitRunArgs drops the options from a dev container's runArgs that Docker
// refuses once the dev container shares the holder's network namespace, and
// with sharedUserns the user namespace options. It returns the remaining
// arguments and the dropped ones, to warn about: the author of
// devcontainer.json didn't plan for the proxy, and the container may work
// without them.
func SplitRunArgs(args []string, sharedUserns bool) (kept, ignored []string) {
	withValue := ignoredFlagsWithValue
	if sharedUserns {
		withValue = slices.Concat(withValue, ignoredUsernsFlags)
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		name, _, hasValue := strings.Cut(arg, "=")
		switch {
		case slices.Contains(ignoredBoolFlags, name), isAttachedShortFlag(arg):
			ignored = append(ignored, arg)
		case slices.Contains(withValue, name):
			if !hasValue && i+1 < len(args) {
				arg += " " + args[i+1]
				i++
			}
			ignored = append(ignored, arg)
		default:
			kept = append(kept, arg)
		}
	}
	return kept, ignored
}

// isAttachedShortFlag catches attached short forms such as -p8080:80 or
// -hname.
func isAttachedShortFlag(arg string) bool {
	return len(arg) > 2 && !strings.HasPrefix(arg, "--") &&
		(strings.HasPrefix(arg, "-p") || strings.HasPrefix(arg, "-h"))
}

package secrets

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	keyring "github.com/zalando/go-keyring"
)

const keyringService = "sh.devsy.secrets"

// keyringChunkSize keeps every keyring entry under the platforms' limits:
// Windows Credential Manager takes at most 2560 bytes, and macOS about 2000
// (go-keyring hex-encodes the value into a 4 KiB command). Longer values are
// stored in chunks.
const keyringChunkSize = 1500

// A chunked value's own entry holds this header; the chunks are separate
// entries. The digest detects a read that raced with a write.
const chunkedPrefix = "devsy-chunked-v1:"

var chunkedHeader = regexp.MustCompile(`^devsy-chunked-v1:([0-9]{1,6}):([0-9a-f]{16})$`)

type keyringBackend struct{}

func chunkKey(key string, i int) string { return key + "#chunk-" + strconv.Itoa(i) }

func valueDigest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])[:16]
}

// splitChunks splits value into parts of at most size bytes, on rune
// boundaries.
func splitChunks(value string, size int) []string {
	var chunks []string
	for len(value) > size {
		end := size
		for end > 0 && !utf8.RuneStart(value[end]) {
			end--
		}
		chunks = append(chunks, value[:end])
		value = value[end:]
	}
	return append(chunks, value)
}

// chunkCount is the number of chunks a stored entry refers to (0: not
// chunked) and the digest of the whole value.
func chunkCount(stored string) (int, string) {
	match := chunkedHeader.FindStringSubmatch(stored)
	if match == nil {
		return 0, ""
	}
	n, _ := strconv.Atoi(match[1])
	return n, match[2]
}

func keyringSet(key, value string) error {
	if err := keyring.Set(keyringService, key, value); err != nil {
		return &BackendUnavailableError{Backend: BackendKeyring, Cause: err}
	}
	return nil
}

func keyringRemove(key string) error {
	err := keyring.Delete(keyringService, key)
	if err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return &BackendUnavailableError{Backend: BackendKeyring, Cause: err}
	}
	return nil
}

// storedChunks is how many chunks the entry under key has now.
func storedChunks(key string) int {
	stored, err := keyring.Get(keyringService, key)
	if err != nil {
		return 0
	}
	count, _ := chunkCount(stored)
	return count
}

// set writes the chunks first and the header last, then removes the chunks
// the previous value had beyond the new count. A value that looks like a
// header is stored in chunks too, so it reads back unchanged.
func (keyringBackend) set(key, value string) error {
	previous := storedChunks(key)
	count := 0
	if len(value) <= keyringChunkSize && !chunkedHeader.MatchString(value) {
		if err := keyringSet(key, value); err != nil {
			return err
		}
	} else {
		var err error
		if count, err = setChunked(key, value); err != nil {
			return err
		}
	}
	for i := count; i < previous; i++ {
		if err := keyringRemove(chunkKey(key, i)); err != nil {
			return err
		}
	}
	return nil
}

// setChunked stores value in chunks, then the header; it returns the count.
func setChunked(key, value string) (int, error) {
	chunks := splitChunks(value, keyringChunkSize)
	for i, chunk := range chunks {
		if err := keyringSet(chunkKey(key, i), chunk); err != nil {
			return 0, err
		}
	}
	header := fmt.Sprintf("%s%d:%s", chunkedPrefix, len(chunks), valueDigest(value))
	return len(chunks), keyringSet(key, header)
}

func (keyringBackend) get(key string) (string, error) {
	stored, err := keyring.Get(keyringService, key)
	if err != nil {
		if errors.Is(err, keyring.ErrNotFound) {
			return "", ErrSecretNotFound
		}

		return "", &BackendUnavailableError{Backend: BackendKeyring, Cause: err}
	}
	count, digest := chunkCount(stored)
	if count == 0 {
		return stored, nil
	}
	var value strings.Builder
	for i := range count {
		chunk, err := keyring.Get(keyringService, chunkKey(key, i))
		if err != nil {
			return "", &BackendUnavailableError{
				Backend: BackendKeyring,
				Cause:   fmt.Errorf("chunk %d of %d: %w", i+1, count, err),
			}
		}
		value.WriteString(chunk)
	}
	if valueDigest(value.String()) != digest {
		return "", &BackendUnavailableError{
			Backend: BackendKeyring,
			Cause:   errors.New("the value changed while it was read; try again"),
		}
	}
	return value.String(), nil
}

func (keyringBackend) remove(key string) error {
	count := storedChunks(key)
	if err := keyringRemove(key); err != nil {
		return err
	}
	for i := range count {
		if err := keyringRemove(chunkKey(key, i)); err != nil {
			return err
		}
	}
	return nil
}

// keyringAvailable probes with a sentinel round-trip, since the keyring can be
// present but unusable (e.g. no D-Bus session on headless Linux).
func keyringAvailable() bool {
	const probeKey = "__devsy_probe__"
	if err := keyring.Set(keyringService, probeKey, "1"); err != nil {
		return false
	}
	_ = keyring.Delete(keyringService, probeKey)

	return true
}

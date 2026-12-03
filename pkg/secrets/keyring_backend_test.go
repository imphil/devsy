package secrets

import (
	"errors"
	"strings"
	"testing"

	keyring "github.com/zalando/go-keyring"
)

func TestKeyringChunksLongValues(t *testing.T) {
	keyring.MockInit()
	backend := keyringBackend{}
	long := strings.Repeat("ä0123456789", 600) // 7200 bytes, two-byte runes

	if err := backend.set("ctx/BIG", long); err != nil {
		t.Fatal(err)
	}
	got, err := backend.get("ctx/BIG")
	if err != nil || got != long {
		t.Fatalf("get: %v, equal=%v", err, got == long)
	}
	if n := checkChunks(t, "ctx/BIG"); n < 2 {
		t.Fatalf("only %d chunks", n)
	}

	// A short value replaces it, and the chunks go.
	if err := backend.set("ctx/BIG", "short"); err != nil {
		t.Fatal(err)
	}
	if got, _ := backend.get("ctx/BIG"); got != "short" {
		t.Fatalf("got %q", got)
	}
	if n := checkChunks(t, "ctx/BIG"); n != 0 {
		t.Fatalf("%d chunks left behind", n)
	}
}

// checkChunks returns how many chunks key has, failing on an oversized one.
func checkChunks(t *testing.T, key string) int {
	t.Helper()
	for i := 0; ; i++ {
		chunk, err := keyring.Get(keyringService, chunkKey(key, i))
		if errors.Is(err, keyring.ErrNotFound) {
			return i
		}
		if len(chunk) > keyringChunkSize {
			t.Fatalf("chunk %d has %d bytes", i, len(chunk))
		}
	}
}

func TestKeyringRemoveChunked(t *testing.T) {
	keyring.MockInit()
	backend := keyringBackend{}
	if err := backend.set("ctx/BIG", strings.Repeat("x", 4000)); err != nil {
		t.Fatal(err)
	}
	if err := backend.remove("ctx/BIG"); err != nil {
		t.Fatal(err)
	}
	if _, err := backend.get("ctx/BIG"); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("get after remove: %v", err)
	}
	if n := checkChunks(t, "ctx/BIG"); n != 0 {
		t.Fatalf("%d chunks left behind", n)
	}
}

func TestKeyringDetectsTornRead(t *testing.T) {
	keyring.MockInit()
	backend := keyringBackend{}
	if err := backend.set("ctx/BIG", strings.Repeat("x", 4000)); err != nil {
		t.Fatal(err)
	}
	if err := keyring.Set(keyringService, chunkKey("ctx/BIG", 1), "changed"); err != nil {
		t.Fatal(err)
	}
	if _, err := backend.get("ctx/BIG"); err == nil {
		t.Fatal("a mixed value was returned")
	}
}

func TestKeyringStoresHeaderLookalikeInChunks(t *testing.T) {
	keyring.MockInit()
	backend := keyringBackend{}
	value := chunkedPrefix + "1:0123456789abcdef"
	if err := backend.set("ctx/ODD", value); err != nil {
		t.Fatal(err)
	}
	if got, err := backend.get("ctx/ODD"); err != nil || got != value {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestSplitChunksKeepsRunes(t *testing.T) {
	for _, chunk := range splitChunks(strings.Repeat("€", 1000), 1000) {
		if !strings.HasPrefix(chunk, "€") || len(chunk)%3 != 0 {
			t.Fatalf("split inside a rune: %d bytes", len(chunk))
		}
	}
}

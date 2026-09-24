package subscription

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestResolveProfilePathOnlyIgnoresStaleCache(t *testing.T) {
	dir := t.TempDir()
	store, err := newCacheStore(filepath.Join(dir, "cache"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "macos-tun.json")
	if err = os.WriteFile(path, []byte(`{"from":"path"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err = store.Save("tun", []byte(`{"from":"cache"}`), ""); err != nil {
		t.Fatal(err)
	}

	got, err := resolveProfile(context.Background(), Entry{
		Tag:  "tun",
		Path: path,
	}, store, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"from":"path"}` {
		t.Fatalf("path-only should ignore cache, got %s", got)
	}
}

func TestResolveProfileURLPrefersCache(t *testing.T) {
	dir := t.TempDir()
	store, err := newCacheStore(filepath.Join(dir, "cache"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "macos-tun.json")
	if err = os.WriteFile(path, []byte(`{"from":"path"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err = store.Save("tun", []byte(`{"from":"cache"}`), ""); err != nil {
		t.Fatal(err)
	}

	got, err := resolveProfile(context.Background(), Entry{
		Tag:  "tun",
		URL:  "https://example.invalid/macos-tun.json",
		Path: path,
	}, store, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"from":"cache"}` {
		t.Fatalf("url+path should keep cache-first, got %s", got)
	}
}

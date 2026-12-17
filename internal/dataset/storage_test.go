/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package dataset_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trawl.cloud/trawl/internal/dataset"
	"trawl.cloud/trawl/internal/storage"
)

func TestInputSHAIsVerifiedAndManifestIsPublishedLast(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := storage.NewFake()
	pcap := []byte("pcap fixture")
	sum := sha256.Sum256(pcap)
	if _, err := store.Put(ctx, "private/capture.pcap", pcap, storage.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "capture.pcap")
	if _, err := dataset.DownloadVerified(ctx, store, "private/capture.pcap", hex.EncodeToString(sum[:]), target); err != nil {
		t.Fatal(err)
	}
	artifactPath := filepath.Join(t.TempDir(), "envelopes.parquet")
	if err := os.WriteFile(artifactPath, []byte("PAR1-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := validManifest()
	manifest.OutputKeys = []string{"derived/trawl-envelope/digest/capture/envelopes.parquet"}
	if err := dataset.PublishFiles(ctx, store, []dataset.FileArtifact{{
		Key: manifest.OutputKeys[0], Path: artifactPath, ContentType: "application/vnd.apache.parquet",
	}}, "derived/trawl-envelope/digest/capture/manifest.json", manifest); err != nil {
		t.Fatal(err)
	}
	artifactInfo, _ := store.Head(ctx, manifest.OutputKeys[0])
	manifestInfo, err := store.Head(ctx, "derived/trawl-envelope/digest/capture/manifest.json")
	if err != nil || !manifestInfo.LastModified.After(artifactInfo.LastModified) {
		t.Fatalf("manifest was not last: artifact=%s manifest=%s error=%v", artifactInfo.LastModified, manifestInfo.LastModified, err)
	}
}

func TestAMismatchedInputLeavesNoPcapAndAnUnverifiedArtifactLeavesNoManifest(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := storage.NewFake()
	if _, err := store.Put(ctx, "private/capture.pcap", []byte("wrong"), storage.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "capture.pcap")
	if _, err := dataset.DownloadVerified(ctx, store, "private/capture.pcap", strings.Repeat("a", 64), target); err == nil {
		t.Fatal("mismatched input was accepted")
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("mismatched pcap exists: %v", err)
	}

	store = storage.NewFake()
	store.SwallowPuts(true)
	path := filepath.Join(t.TempDir(), "artifact")
	if err := os.WriteFile(path, []byte("body"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := validManifest()
	manifest.OutputKeys = []string{"derived/artifact"}
	if err := dataset.PublishFiles(ctx, store, []dataset.FileArtifact{{Key: "derived/artifact", Path: path}}, "derived/manifest.json", manifest); err == nil {
		t.Fatal("unverified artifact was accepted")
	}
	if _, err := store.Head(ctx, "derived/manifest.json"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("completion manifest exists: %v", err)
	}
}

func TestArchiveVerifiedIsIdempotentOnlyForTheSameObjectIdentity(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := storage.NewFake()
	path := filepath.Join(t.TempDir(), "capture.pcap")
	body := []byte("sealed pcap")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])
	key := "stratosphere/ctu-13-1/capture.pcap"
	if err := dataset.ArchiveVerified(ctx, store, key, digest, "application/vnd.tcpdump.pcap", path); err != nil {
		t.Fatal(err)
	}
	if err := dataset.ArchiveVerified(ctx, store, key, digest, "application/vnd.tcpdump.pcap", path); err != nil {
		t.Fatalf("matching retry was not idempotent: %v", err)
	}

	other := filepath.Join(t.TempDir(), "capture.pcap")
	if err := os.WriteFile(other, []byte("different pcap"), 0o600); err != nil {
		t.Fatal(err)
	}
	otherSum := sha256.Sum256([]byte("different pcap"))
	if err := dataset.ArchiveVerified(ctx, store, key, hex.EncodeToString(otherSum[:]), "application/vnd.tcpdump.pcap", other); err == nil {
		t.Fatal("archive collision with a different identity was accepted")
	}
}

func validManifest() dataset.Manifest {
	started := time.Date(2026, time.September, 29, 20, 0, 0, 0, time.UTC)
	return dataset.Manifest{
		SchemaVersion: "trawl.dataset-run/v1alpha1", CaptureID: "capture", RunID: "run",
		Input:       dataset.InputIdentity{ObjectKey: "private/capture.pcap", SHA256: strings.Repeat("a", 64)},
		LabelsInput: dataset.InputIdentity{ObjectKey: "private/labels.binetflow", SHA256: strings.Repeat("e", 64)},
		Analyzers: map[string]dataset.AnalyzerIdentity{
			"zeek":     {ImageDigest: "registry/zeek@sha256:" + strings.Repeat("b", 64), Version: "8.0.10"},
			"suricata": {ImageDigest: "registry/suricata@sha256:" + strings.Repeat("c", 64), Version: "8.0.6"},
		},
		AnalyzerContentDigest: "sha256:" + strings.Repeat("d", 64), TrawlVersion: "v0.0.0-pilot", TrawlCommit: "0123456789abcdef",
		StartedAt: started, CompletedAt: started.Add(time.Minute),
	}
}

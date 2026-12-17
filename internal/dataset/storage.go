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

package dataset

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"trawl.cloud/trawl/internal/storage"
)

const (
	contentTypeJSON = "application/json"
	metadataSHA256  = "sha256"
)

type ObjectDownloader interface {
	Download(context.Context, string, io.Writer) (storage.ObjectInfo, error)
}

// DownloadVerified installs an object only after streaming SHA-256 validation.
func DownloadVerified(ctx context.Context, source ObjectDownloader, key, expectedSHA256, target string) (storage.ObjectInfo, error) {
	if key == "" || !validSHA256(expectedSHA256) {
		return storage.ObjectInfo{}, errors.New("source key and 64-character SHA-256 are required")
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return storage.ObjectInfo{}, err
	}
	partial := target + ".partial"
	//nolint:gosec // target is a fixed path rendered into the isolated Job.
	file, err := os.OpenFile(partial, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return storage.ObjectInfo{}, err
	}
	hash := sha256.New()
	info, downloadErr := source.Download(ctx, key, io.MultiWriter(file, hash))
	closeErr := file.Close()
	if downloadErr != nil || closeErr != nil {
		_ = os.Remove(partial)
		return storage.ObjectInfo{}, errors.Join(downloadErr, closeErr)
	}
	if hex.EncodeToString(hash.Sum(nil)) != strings.ToLower(expectedSHA256) {
		_ = os.Remove(partial)
		return storage.ObjectInfo{}, errors.New("downloaded object SHA-256 differs from declared identity")
	}
	if err := os.Rename(partial, target); err != nil {
		_ = os.Remove(partial)
		return storage.ObjectInfo{}, err
	}
	return info, nil
}

type InputIdentity struct {
	ObjectKey string `json:"objectKey"`
	SHA256    string `json:"sha256"`
}

type AnalyzerIdentity struct {
	ImageDigest string `json:"imageDigest"`
	Version     string `json:"version"`
}

// Manifest is the complete reproducibility identity written last.
type Manifest struct {
	SchemaVersion         string                      `json:"schemaVersion"`
	CaptureID             string                      `json:"captureID"`
	RunID                 string                      `json:"runID"`
	Input                 InputIdentity               `json:"input"`
	LabelsInput           InputIdentity               `json:"labelsInput"`
	Analyzers             map[string]AnalyzerIdentity `json:"analyzers"`
	AnalyzerContentDigest string                      `json:"analyzerContentDigest"`
	TrawlVersion          string                      `json:"trawlVersion"`
	TrawlCommit           string                      `json:"trawlCommit"`
	StartedAt             time.Time                   `json:"startedAt"`
	CompletedAt           time.Time                   `json:"completedAt"`
	Counts                RecordCounts                `json:"counts"`
	OutputKeys            []string                    `json:"outputKeys"`
	LabelReport           MatchReport                 `json:"labelReport"`
	ZeekComparison        ZeekComparison              `json:"zeekComparison"`
}

func (manifest Manifest) Validate() error {
	if manifest.SchemaVersion == "" || manifest.CaptureID == "" || manifest.RunID == "" || manifest.Input.ObjectKey == "" ||
		!validSHA256(manifest.Input.SHA256) || manifest.LabelsInput.ObjectKey == "" || !validSHA256(manifest.LabelsInput.SHA256) ||
		manifest.AnalyzerContentDigest == "" || manifest.TrawlVersion == "" || manifest.TrawlCommit == "" ||
		manifest.StartedAt.IsZero() || manifest.CompletedAt.Before(manifest.StartedAt) || len(manifest.OutputKeys) == 0 {
		return errors.New("manifest is missing reproducibility identity")
	}
	for _, name := range []string{"zeek", "suricata"} {
		if !strings.Contains(manifest.Analyzers[name].ImageDigest, "@sha256:") {
			return fmt.Errorf("manifest analyzer %s is not digest pinned", name)
		}
	}
	return nil
}

type FileArtifact struct {
	Key, Path, ContentType string
}

// ArchiveVerified conditionally installs one sealed input in archival storage.
// A retry succeeds only when the existing object has the same byte length and
// declared SHA-256; a key collision is never treated as completion.
func ArchiveVerified(ctx context.Context, store storage.Store, key, expectedSHA256, contentType, source string) (returnErr error) {
	if key == "" || !validSHA256(expectedSHA256) || contentType == "" {
		return errors.New("archive key, content type, and 64-character SHA-256 are required")
	}
	//nolint:gosec // source is a fixed path in the isolated Job work volume.
	file, err := os.Open(source)
	if err != nil {
		return err
	}
	defer func() {
		returnErr = errors.Join(returnErr, file.Close())
	}()
	stat, err := file.Stat()
	if err != nil {
		return err
	}
	if info, headErr := store.Head(ctx, key); headErr == nil {
		if info.Size == stat.Size() && strings.EqualFold(info.Metadata[metadataSHA256], expectedSHA256) {
			return nil
		}
		return errors.New("archive key already contains a different object identity")
	} else if !errors.Is(headErr, storage.ErrNotFound) {
		return headErr
	}
	_, err = store.PutStream(ctx, key, file, stat.Size(), storage.PutOptions{
		IfNotExists: true, ContentType: contentType,
		Metadata: map[string]string{metadataSHA256: expectedSHA256}, Timeout: 2 * time.Hour,
	})
	if err != nil && !errors.Is(err, storage.ErrAlreadyExists) {
		return err
	}
	info, err := store.Head(ctx, key)
	if err != nil || info.Size != stat.Size() || !strings.EqualFold(info.Metadata[metadataSHA256], expectedSHA256) {
		return errors.New("archived object could not be verified")
	}
	return nil
}

// PublishFiles verifies each object before conditionally writing the manifest.
func PublishFiles(ctx context.Context, store storage.Store, artifacts []FileArtifact, manifestKey string, manifest Manifest) error {
	if err := manifest.Validate(); err != nil {
		return err
	}
	keys := make([]string, len(artifacts))
	for i := range artifacts {
		keys[i] = artifacts[i].Key
	}
	want := append([]string(nil), manifest.OutputKeys...)
	slices.Sort(keys)
	slices.Sort(want)
	if !slices.Equal(keys, want) {
		return errors.New("manifest output keys differ from published artifacts")
	}
	for i := range artifacts {
		artifact := &artifacts[i]
		//nolint:gosec // paths are fixed ephemeral output locations.
		file, err := os.Open(artifact.Path)
		if err != nil {
			return err
		}
		stat, err := file.Stat()
		if err != nil {
			_ = file.Close()
			return err
		}
		hash := sha256.New()
		if _, err := io.Copy(hash, file); err != nil {
			_ = file.Close()
			return err
		}
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			_ = file.Close()
			return err
		}
		digest := hex.EncodeToString(hash.Sum(nil))
		_, putErr := store.PutStream(ctx, artifact.Key, file, stat.Size(), storage.PutOptions{IfNotExists: true, ContentType: artifact.ContentType, Metadata: map[string]string{metadataSHA256: digest}, Timeout: 2 * time.Hour})
		closeErr := file.Close()
		if putErr != nil || closeErr != nil {
			return errors.Join(putErr, closeErr)
		}
		info, err := store.Head(ctx, artifact.Key)
		if err != nil || info.Size != stat.Size() || info.Metadata[metadataSHA256] != digest {
			return fmt.Errorf("derived artifact %d could not be verified", i)
		}
	}
	encoded, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	sum := sha256.Sum256(encoded)
	_, err = store.Put(ctx, manifestKey, encoded, storage.PutOptions{IfNotExists: true, ContentType: contentTypeJSON, Metadata: map[string]string{metadataSHA256: hex.EncodeToString(sum[:])}})
	if err != nil {
		return err
	}
	info, err := store.Head(ctx, manifestKey)
	if err != nil || info.Size != int64(len(encoded)) {
		return errors.New("completion manifest could not be verified")
	}
	return nil
}

func validSHA256(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func EnvelopePrefix(contentDigest, captureID string) (string, error) {
	digest := strings.TrimPrefix(contentDigest, "sha256:")
	if !validSHA256(digest) || captureID == "" || strings.Contains(captureID, "/") || strings.Contains(captureID, "..") {
		return "", errors.New("invalid content digest or capture ID")
	}
	return "derived/trawl-envelope/" + digest + "/" + captureID + "/", nil
}

func LabelKey(captureID string) (string, error) {
	if captureID == "" || strings.Contains(captureID, "/") || strings.Contains(captureID, "..") {
		return "", errors.New("invalid capture ID")
	}
	return "labels/" + captureID + ".parquet", nil
}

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

// Command dataset-pilot is the tokenless worker used by the offline analysis
// Job. Its subcommands deliberately divide credentials: fetch can only read
// sealed MinIO objects, archive can only write and verify pcap R2 objects,
// process can only write derived R2 objects, and audit-sidecar can only commit
// through the existing mTLS sink.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"trawl.cloud/trawl/internal/audit"
	"trawl.cloud/trawl/internal/config"
	"trawl.cloud/trawl/internal/dataset"
	"trawl.cloud/trawl/internal/sanitize"
	"trawl.cloud/trawl/internal/storage"
)

var (
	version = "dev"
	commit  = "unknown"
)

const outcomeFile = "outcome"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "dataset-pilot: %s\n", sanitize.Error(err))
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: dataset-pilot (fetch|archive|process|audit-sidecar)")
	}
	switch args[0] {
	case "fetch":
		return runFetch(ctx, args[1:])
	case "archive":
		return runArchive(ctx, args[1:])
	case "process":
		return runProcess(ctx, args[1:])
	case "audit-sidecar":
		return runAuditSidecar(ctx, args[1:])
	default:
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func runFetch(ctx context.Context, args []string) error {
	set := flag.NewFlagSet("fetch", flag.ContinueOnError)
	endpoint := set.String("endpoint", "", "Private S3-compatible endpoint.")
	bucket := set.String("bucket", "", "Private source bucket.")
	region := set.String("region", "auto", "S3 region.")
	useTLS := set.Bool("use-tls", true, "Use TLS for the private S3-compatible endpoint.")
	pcapKey := set.String("pcap-key", "", "Source pcap object key.")
	pcapSHA := set.String("pcap-sha256", "", "Expected pcap SHA-256.")
	labelsKey := set.String("labels-key", "", "Source label object key.")
	labelsSHA := set.String("labels-sha256", "", "Expected labels SHA-256.")
	credentials := set.String("credentials-dir", "", "Mounted read credential directory.")
	work := set.String("work-dir", "", "Ephemeral work directory.")
	progress := set.String("progress-dir", "", "Audit handshake directory.")
	if err := set.Parse(args); err != nil {
		return err
	}
	if err := waitFor(ctx, filepath.Join(*progress, dataset.MarkerAuthorized)); err != nil {
		return err
	}
	directories := []string{
		*work,
		filepath.Join(*work, "logs", "zeek"),
		filepath.Join(*work, "logs", "plain-zeek"),
		filepath.Join(*work, "logs", "suricata"),
	}
	for _, directory := range directories {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			return failAndWait(ctx, *progress, err)
		}
	}
	store, err := storage.NewS3Store(config.BucketConfig{
		Endpoint: *endpoint, Bucket: *bucket, Region: *region, CredentialsPath: *credentials, UseTLS: *useTLS,
	})
	if err != nil {
		return failAndWait(ctx, *progress, err)
	}
	pcapPath := filepath.Join(*work, "capture.pcap")
	if _, err := dataset.DownloadVerified(ctx, store, *pcapKey, *pcapSHA, pcapPath); err != nil {
		return failAndWait(ctx, *progress, err)
	}
	labelsPath := filepath.Join(*work, "labels.binetflow")
	if _, err := dataset.DownloadVerified(ctx, store, *labelsKey, *labelsSHA, labelsPath); err != nil {
		return failAndWait(ctx, *progress, err)
	}
	return writeMarker(*progress, dataset.MarkerInputSealed)
}

func runArchive(ctx context.Context, args []string) error {
	set := flag.NewFlagSet("archive", flag.ContinueOnError)
	endpoint := set.String("endpoint", "", "Private archival S3 endpoint.")
	bucket := set.String("bucket", "", "Private pcap archive bucket.")
	region := set.String("region", "auto", "S3 region.")
	pcapKey := set.String("pcap-key", "", "Archival pcap object key.")
	pcapSHA := set.String("pcap-sha256", "", "Expected pcap SHA-256.")
	labelsKey := set.String("labels-key", "", "Archival label object key.")
	labelsSHA := set.String("labels-sha256", "", "Expected labels SHA-256.")
	credentials := set.String("credentials-dir", "", "Mounted archive-writer credential directory.")
	work := set.String("work-dir", "", "Ephemeral work directory.")
	progress := set.String("progress-dir", "", "Coordination marker directory.")
	if err := set.Parse(args); err != nil {
		return err
	}
	if err := waitFor(ctx, filepath.Join(*progress, dataset.MarkerInputSealed)); err != nil {
		return err
	}
	store, err := storage.NewS3Store(config.BucketConfig{
		Endpoint: *endpoint, Bucket: *bucket, Region: *region, CredentialsPath: *credentials, UseTLS: true,
	})
	if err == nil {
		err = dataset.ArchiveVerified(
			ctx, store, *pcapKey, *pcapSHA, "application/vnd.tcpdump.pcap", filepath.Join(*work, "capture.pcap"),
		)
	}
	if err == nil {
		err = dataset.ArchiveVerified(
			ctx, store, *labelsKey, *labelsSHA, "text/csv", filepath.Join(*work, "labels.binetflow"),
		)
	}
	if err != nil {
		if markerErr := writeMarker(*progress, dataset.MarkerArchiveFailed); markerErr != nil {
			return errors.Join(err, markerErr)
		}
		<-ctx.Done()
		return err
	}
	if err := writeMarker(*progress, dataset.MarkerArchiveComplete); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

func runProcess(ctx context.Context, args []string) error {
	set := flag.NewFlagSet("process", flag.ContinueOnError)
	runID := set.String("run-id", "", "Immutable dataset run identity.")
	captureID := set.String("capture-id", "", "Dataset capture identity.")
	pcapKey := set.String("pcap-key", "", "Source pcap object key.")
	pcapSHA := set.String("pcap-sha256", "", "Source pcap SHA-256.")
	labelsKey := set.String("labels-key", "", "Source label object key.")
	labelsSHA := set.String("labels-sha256", "", "Source label SHA-256.")
	endpoint := set.String("output-endpoint", "", "Private derived S3 endpoint.")
	bucket := set.String("output-bucket", "", "Private derived bucket.")
	region := set.String("output-region", "auto", "S3 region.")
	credentials := set.String("credentials-dir", "", "Mounted write credential directory.")
	work := set.String("work-dir", "", "Ephemeral work directory.")
	content := set.String("content-dir", "", "Resolved analyzer content directory.")
	zeekImage := set.String("zeek-image", "", "Digest-pinned Zeek image.")
	zeekVersion := set.String("zeek-version", "", "Zeek version.")
	suricataImage := set.String("suricata-image", "", "Digest-pinned Suricata image.")
	suricataVersion := set.String("suricata-version", "", "Suricata version.")
	progress := set.String("progress-dir", "", "Audit handshake directory.")
	if err := set.Parse(args); err != nil {
		return err
	}
	if err := waitForArchive(ctx, *progress); err != nil {
		return failAndWait(ctx, *progress, err)
	}
	startedAt, err := markerTime(filepath.Join(*progress, dataset.MarkerAuthorized))
	if err != nil {
		return failAndWait(ctx, *progress, err)
	}
	result, err := dataset.RunPipeline(dataset.PipelineOptions{
		RunID: *runID, CaptureID: *captureID, PcapObjectKey: *pcapKey, PcapSHA256: *pcapSHA,
		LabelsObjectKey: *labelsKey, LabelsSHA256: *labelsSHA,
		ZeekDirectory: filepath.Join(*work, "logs", "zeek"), PlainZeekDirectory: filepath.Join(*work, "logs", "plain-zeek"),
		SuricataEVEPath: filepath.Join(*work, "logs", "suricata", "eve.json"), ContentDirectory: *content,
		LabelsPath: filepath.Join(*work, "labels.binetflow"), OutputDirectory: filepath.Join(*work, "output"),
		ZeekVersion: *zeekVersion, SuricataVersion: *suricataVersion, ZeekImage: *zeekImage, SuricataImage: *suricataImage,
		TrawlVersion: version, TrawlCommit: commit,
		StartedAt: startedAt, CompletedAt: time.Now().UTC(), MatchTolerance: time.Second,
	})
	if err != nil {
		return failAndWait(ctx, *progress, err)
	}
	store, err := storage.NewS3Store(config.BucketConfig{
		Endpoint: *endpoint, Bucket: *bucket, Region: *region, CredentialsPath: *credentials, UseTLS: true,
	})
	if err != nil {
		return failAndWait(ctx, *progress, err)
	}
	if err := dataset.PublishFiles(ctx, store, result.Artifacts, result.ManifestKey, result.Manifest); err != nil {
		return failAndWait(ctx, *progress, err)
	}
	return outcomeAndWait(ctx, *progress, audit.DecisionSucceeded)
}

func runAuditSidecar(ctx context.Context, args []string) error {
	set := flag.NewFlagSet("audit-sidecar", flag.ContinueOnError)
	endpoint := set.String("endpoint", "", "Audit sink endpoint.")
	serverName := set.String("server-name", "", "Audit sink TLS server name.")
	runID := set.String("run-id", "", "Immutable dataset run identity.")
	captureID := set.String("capture-id", "", "Dataset capture identity.")
	progress := set.String("progress-dir", "", "Audit handshake directory.")
	tlsDirectory := set.String("tls-dir", "", "Mounted audit mTLS directory.")
	if err := set.Parse(args); err != nil {
		return err
	}
	client, err := audit.NewClient(audit.ClientOptions{
		Endpoint: *endpoint, ServerName: *serverName, CAFile: filepath.Join(*tlsDirectory, "ca.crt"),
		CertFile: filepath.Join(*tlsDirectory, "tls.crt"), KeyFile: filepath.Join(*tlsDirectory, "tls.key"),
	})
	if err != nil {
		return err
	}
	gate := dataset.AuditGate{Committer: client, RunID: *runID, CaptureID: *captureID, Directory: *progress}
	if err := gate.Authorize(ctx); err != nil {
		return err
	}
	outcomePath := filepath.Join(*progress, outcomeFile)
	if err := waitFor(ctx, outcomePath); err != nil {
		return err
	}
	//nolint:gosec // path is fixed on the shared ephemeral volume.
	encoded, err := os.ReadFile(outcomePath)
	if err != nil {
		return err
	}
	if err := gate.CommitOutcome(ctx, strings.TrimSpace(string(encoded))); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

func failAndWait(ctx context.Context, progress string, cause error) error {
	waitErr := outcomeAndWait(ctx, progress, audit.DecisionFailed)
	return errors.Join(cause, waitErr)
}

func outcomeAndWait(ctx context.Context, progress, decision string) error {
	if progress == "" {
		return errors.New("progress directory is required")
	}
	if err := os.MkdirAll(progress, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(progress, outcomeFile), []byte(decision+"\n"), 0o600); err != nil {
		return err
	}
	return waitFor(ctx, filepath.Join(progress, dataset.MarkerAudited))
}

func waitFor(ctx context.Context, path string) error {
	if path == "" || path == dataset.MarkerAuthorized || path == dataset.MarkerAudited {
		return errors.New("marker path is required")
	}
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := os.Stat(path); err == nil {
			return nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func markerTime(path string) (time.Time, error) {
	info, err := os.Stat(path)
	if err != nil {
		return time.Time{}, err
	}
	return info.ModTime().UTC(), nil
}

func writeMarker(directory, name string) error {
	if directory == "" || name == "" {
		return errors.New("marker directory and name are required")
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	path := filepath.Join(directory, name)
	temporary := path + ".partial"
	if err := os.WriteFile(temporary, []byte("ok\n"), 0o600); err != nil {
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		_ = os.Remove(temporary)
		return err
	}
	return nil
}

func waitForArchive(ctx context.Context, progress string) error {
	complete := filepath.Join(progress, dataset.MarkerArchiveComplete)
	failed := filepath.Join(progress, dataset.MarkerArchiveFailed)
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := os.Stat(complete); err == nil {
			return nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if _, err := os.Stat(failed); err == nil {
			return errors.New("pcap archival failed")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

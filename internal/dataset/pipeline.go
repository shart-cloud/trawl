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
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"trawl.cloud/trawl/internal/observation"
)

const manifestSchemaVersion = "trawl.dataset-manifest/v1"

type PipelineOptions struct {
	RunID, CaptureID                  string
	PcapObjectKey, PcapSHA256         string
	LabelsObjectKey, LabelsSHA256     string
	ZeekDirectory, PlainZeekDirectory string
	SuricataEVEPath, ContentDirectory string
	LabelsPath, OutputDirectory       string
	ZeekVersion, SuricataVersion      string
	ZeekImage, SuricataImage          string
	TrawlVersion, TrawlCommit         string
	StartedAt, CompletedAt            time.Time
	MatchTolerance                    time.Duration
}

type PipelineResult struct {
	Manifest    Manifest
	Artifacts   []FileArtifact
	ManifestKey string
}

// RunPipeline transforms analyzer logs already present on the Job's ephemeral
// volume. It performs no network calls; publication is a separate, conditional
// step so a failed transform cannot leave a completion manifest.
func RunPipeline(options PipelineOptions) (PipelineResult, error) {
	if options.RunID == "" || options.CaptureID == "" || options.OutputDirectory == "" || options.LabelsPath == "" ||
		options.StartedAt.IsZero() || options.CompletedAt.Before(options.StartedAt) {
		return PipelineResult{}, errors.New("pipeline identity, paths, and run times are required")
	}
	contentDigest, err := DigestTree(options.ContentDirectory)
	if err != nil {
		return PipelineResult{}, err
	}
	origin := observation.AnalysisRunOrigin{UID: options.RunID, CaptureID: options.CaptureID, ContentDigest: contentDigest}
	envelopes, counts, err := NormalizeLogs(NormalizeOptions{
		ZeekDirectory: options.ZeekDirectory, SuricataEVEPath: options.SuricataEVEPath,
		ZeekVersion: options.ZeekVersion, SuricataVersion: options.SuricataVersion,
		ObservedAt: options.CompletedAt, Run: origin,
	})
	if err != nil {
		return PipelineResult{}, err
	}
	rows := make([]EnvelopeRow, len(envelopes))
	for i := range envelopes {
		rows[i], err = NewEnvelopeRow(options.CaptureID, &envelopes[i])
		if err != nil {
			return PipelineResult{}, err
		}
	}
	//nolint:gosec // labelsPath is fixed inside the isolated Job's work volume.
	labelFile, err := os.Open(options.LabelsPath)
	if err != nil {
		return PipelineResult{}, err
	}
	flowLabels, parseErr := ReadCTUBinetflow(labelFile)
	closeErr := labelFile.Close()
	if parseErr != nil || closeErr != nil {
		return PipelineResult{}, errors.Join(parseErr, closeErr)
	}
	labelRows, labelReport := JoinLabels(options.CaptureID, envelopes, flowLabels, options.MatchTolerance)
	comparison, err := CompareZeekLogs(options.ZeekDirectory, options.PlainZeekDirectory)
	if err != nil {
		return PipelineResult{}, err
	}
	if err := os.MkdirAll(options.OutputDirectory, 0o700); err != nil {
		return PipelineResult{}, err
	}

	envelopePath := filepath.Join(options.OutputDirectory, "envelopes.parquet")
	labelPath := filepath.Join(options.OutputDirectory, "labels.parquet")
	if err := writeParquet(envelopePath, func(file *os.File) error { return WriteEnvelopeParquet(file, rows) }); err != nil {
		return PipelineResult{}, err
	}
	if err := writeParquet(labelPath, func(file *os.File) error { return WriteLabelParquet(file, labelRows) }); err != nil {
		return PipelineResult{}, err
	}
	matchPath := filepath.Join(options.OutputDirectory, "match-report.json")
	comparisonPath := filepath.Join(options.OutputDirectory, "zeek-comparison.json")
	samplePath := filepath.Join(options.OutputDirectory, "joined-sample.json")
	if err := writeJSON(matchPath, labelReport); err != nil {
		return PipelineResult{}, err
	}
	if err := writeJSON(comparisonPath, comparison); err != nil {
		return PipelineResult{}, err
	}
	sampleSize := min(20, len(labelRows))
	if err := writeJSON(samplePath, labelRows[:sampleSize]); err != nil {
		return PipelineResult{}, err
	}

	prefix, err := EnvelopePrefix(contentDigest, options.CaptureID)
	if err != nil {
		return PipelineResult{}, err
	}
	remoteLabelKey, err := LabelKey(options.CaptureID)
	if err != nil {
		return PipelineResult{}, err
	}
	artifacts := []FileArtifact{
		{Key: prefix + "envelopes.parquet", Path: envelopePath, ContentType: "application/vnd.apache.parquet"},
		{Key: remoteLabelKey, Path: labelPath, ContentType: "application/vnd.apache.parquet"},
		{Key: prefix + "match-report.json", Path: matchPath, ContentType: contentTypeJSON},
		{Key: prefix + "zeek-comparison.json", Path: comparisonPath, ContentType: contentTypeJSON},
		{Key: prefix + "joined-sample.json", Path: samplePath, ContentType: contentTypeJSON},
	}
	outputKeys := make([]string, len(artifacts))
	for i := range artifacts {
		outputKeys[i] = artifacts[i].Key
	}
	manifest := Manifest{
		SchemaVersion: manifestSchemaVersion, CaptureID: options.CaptureID, RunID: options.RunID,
		Input:       InputIdentity{ObjectKey: options.PcapObjectKey, SHA256: options.PcapSHA256},
		LabelsInput: InputIdentity{ObjectKey: options.LabelsObjectKey, SHA256: options.LabelsSHA256},
		Analyzers: map[string]AnalyzerIdentity{
			"zeek":     {ImageDigest: options.ZeekImage, Version: options.ZeekVersion},
			"suricata": {ImageDigest: options.SuricataImage, Version: options.SuricataVersion},
		},
		AnalyzerContentDigest: contentDigest, TrawlVersion: options.TrawlVersion, TrawlCommit: options.TrawlCommit,
		StartedAt: options.StartedAt, CompletedAt: options.CompletedAt, Counts: counts, OutputKeys: outputKeys,
		LabelReport: labelReport, ZeekComparison: comparison,
	}
	if err := manifest.Validate(); err != nil {
		return PipelineResult{}, err
	}
	return PipelineResult{Manifest: manifest, Artifacts: artifacts, ManifestKey: prefix + "manifest.json"}, nil
}

func writeParquet(path string, write func(*os.File) error) error {
	//nolint:gosec // output paths are fixed inside the isolated Job.
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	writeErr := write(file)
	closeErr := file.Close()
	return errors.Join(writeErr, closeErr)
}

func writeJSON(path string, value any) error {
	encoded, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	return os.WriteFile(path, encoded, 0o600)
}

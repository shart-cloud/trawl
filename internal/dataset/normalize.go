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
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"trawl.cloud/trawl/internal/observation"
)

var zeekLogTypes = map[string]observation.ZeekLogType{
	"conn.log": observation.ZeekConn, "dns.log": observation.ZeekDNS,
	"http.log": observation.ZeekHTTP, "ssl.log": observation.ZeekSSL,
	"x509.log": observation.ZeekX509, "files.log": observation.ZeekFiles,
	"notice.log": observation.ZeekNotice, "weird.log": observation.ZeekWeird,
}

// RecordCounts separates analyzer input, emitted output and coverage gaps.
type RecordCounts struct {
	ByLogType   map[string]int64 `json:"byLogType"`
	Emitted     int64            `json:"emitted"`
	Malformed   int64            `json:"malformed"`
	Unsupported int64            `json:"unsupported"`
}

type NormalizeOptions struct {
	ZeekDirectory, SuricataEVEPath string
	ZeekVersion, SuricataVersion   string
	ObservedAt                     time.Time
	Run                            observation.AnalysisRunOrigin
}

// NormalizeLogs runs the production analyzer parsers and then supplies the
// v1alpha2 analysis origin before normative validation.
func NormalizeLogs(options NormalizeOptions) ([]observation.ObservationV1Alpha2, RecordCounts, error) {
	counts := RecordCounts{ByLogType: make(map[string]int64)}
	if options.ObservedAt.IsZero() {
		return nil, counts, errors.New("observed-at time is required")
	}
	zeek := &observation.ZeekNormalizer{Version: observation.StaticVersion(options.ZeekVersion), Now: func() time.Time { return options.ObservedAt.UTC() }}
	var out []observation.ObservationV1Alpha2
	names := make([]string, 0, len(zeekLogTypes))
	for name := range zeekLogTypes {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		path := filepath.Join(options.ZeekDirectory, name)
		if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, counts, err
		}
		logType := zeekLogTypes[name]
		if err := scanLines(path, func(line []byte) {
			counts.ByLogType["zeek."+string(logType)]++
			base, err := zeek.Normalize(logType, line)
			if err != nil {
				counts.Malformed++
				return
			}
			converted, err := observation.NewAnalysisObservation(base, options.Run)
			if err != nil || observation.ValidateV1Alpha2(converted) != nil {
				counts.Malformed++
				return
			}
			out = append(out, *converted)
			counts.Emitted++
		}); err != nil {
			return nil, counts, err
		}
	}
	if options.SuricataEVEPath != "" {
		suricata := &observation.SuricataNormalizer{Version: observation.StaticVersion(options.SuricataVersion), Now: func() time.Time { return options.ObservedAt.UTC() }}
		if err := scanLines(options.SuricataEVEPath, func(line []byte) {
			counts.ByLogType["suricata.eve"]++
			base, _, err := suricata.Normalize(line)
			switch {
			case errors.Is(err, observation.ErrUnsupportedRecord):
				counts.Unsupported++
			case err != nil:
				counts.Malformed++
			case base == nil:
			case base != nil:
				converted, convertErr := observation.NewAnalysisObservation(base, options.Run)
				if convertErr != nil || observation.ValidateV1Alpha2(converted) != nil {
					counts.Malformed++
					return
				}
				out = append(out, *converted)
				counts.Emitted++
			}
		}); err != nil {
			return nil, counts, err
		}
	}
	return out, counts, nil
}

func scanLines(path string, consume func([]byte)) error {
	//nolint:gosec // paths are fixed ephemeral-volume locations.
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64<<10), 16<<20)
	for scanner.Scan() {
		if line := scanner.Bytes(); len(strings.TrimSpace(string(line))) > 0 {
			consume(append([]byte(nil), line...))
		}
	}
	return scanner.Err()
}

// DigestTree computes content identity, excluding fetch-time status metadata.
func DigestTree(root string) (string, error) {
	var paths []string
	if err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type().IsRegular() && entry.Name() != ".trawl-content-status.json" {
			paths = append(paths, path)
		}
		return nil
	}); err != nil {
		return "", err
	}
	slices.Sort(paths)
	hash := sha256.New()
	for _, path := range paths {
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return "", err
		}
		_, _ = io.WriteString(hash, filepath.ToSlash(relative))
		_, _ = hash.Write([]byte{0})
		//nolint:gosec // path came from WalkDir beneath root.
		file, err := os.Open(path)
		if err != nil {
			return "", err
		}
		_, copyErr := io.Copy(hash, file)
		closeErr := file.Close()
		if copyErr != nil {
			return "", copyErr
		}
		if closeErr != nil {
			return "", closeErr
		}
		_, _ = hash.Write([]byte{0})
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil)), nil
}

type ZeekComparison struct {
	ExpectedByLogType map[string]int64 `json:"expectedByLogType"`
	ActualByLogType   map[string]int64 `json:"actualByLogType"`
	DifferingRecords  []string         `json:"differingRecords"`
}

// CompareZeekLogs compares canonical JSON multisets so scheduling order is not
// mistaken for an analyzer difference.
func CompareZeekLogs(actualDirectory, expectedDirectory string) (ZeekComparison, error) {
	result := ZeekComparison{ExpectedByLogType: make(map[string]int64), ActualByLogType: make(map[string]int64)}
	names := make([]string, 0, len(zeekLogTypes))
	for name := range zeekLogTypes {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		actual, err := canonicalRecords(filepath.Join(actualDirectory, name))
		if err != nil {
			return result, err
		}
		expected, err := canonicalRecords(filepath.Join(expectedDirectory, name))
		if err != nil {
			return result, err
		}
		kind := string(zeekLogTypes[name])
		for _, count := range actual {
			result.ActualByLogType[kind] += count
		}
		for _, count := range expected {
			result.ExpectedByLogType[kind] += count
		}
		keys := make(map[string]struct{}, len(actual)+len(expected))
		for key := range actual {
			keys[key] = struct{}{}
		}
		for key := range expected {
			keys[key] = struct{}{}
		}
		ordered := make([]string, 0, len(keys))
		for key := range keys {
			ordered = append(ordered, key)
		}
		slices.Sort(ordered)
		for _, key := range ordered {
			if actual[key] != expected[key] {
				result.DifferingRecords = append(result.DifferingRecords, fmt.Sprintf("%s:%s:trawl=%d:plain=%d", kind, key, actual[key], expected[key]))
			}
		}
	}
	return result, nil
}

func canonicalRecords(path string) (map[string]int64, error) {
	records := make(map[string]int64)
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return records, nil
	} else if err != nil {
		return nil, err
	}
	err := scanLines(path, func(line []byte) {
		var value any
		if json.Unmarshal(line, &value) != nil {
			sum := sha256.Sum256(line)
			records["malformed-"+hex.EncodeToString(sum[:])]++
			return
		}
		canonical, _ := json.Marshal(value)
		sum := sha256.Sum256(canonical)
		records[hex.EncodeToString(sum[:])]++
	})
	return records, err
}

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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trawl.cloud/trawl/internal/dataset"
	"trawl.cloud/trawl/internal/observation"
)

func TestOfflineLogsBecomeV1Alpha2WithoutLosingPacketTime(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	zeek := filepath.Join(root, "zeek")
	if err := os.MkdirAll(zeek, 0o700); err != nil {
		t.Fatal(err)
	}
	conn := `{"ts":1312969613.047277,"uid":"C1","community_id":"1:test","id.orig_h":"10.0.0.1","id.orig_p":12345,"id.resp_h":"198.51.100.2","id.resp_p":80,"proto":"tcp","duration":1.5,"conn_state":"SF"}` + "\n"
	if err := os.WriteFile(filepath.Join(zeek, "conn.log"), []byte(conn), 0o600); err != nil {
		t.Fatal(err)
	}
	evePath := filepath.Join(root, "eve.json")
	if err := os.WriteFile(evePath, []byte(`{"timestamp":"2011-08-10T09:46:53.047277+0000","event_type":"dns"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	observedAt := time.Date(2026, time.September, 29, 20, 0, 0, 0, time.UTC)
	got, counts, err := dataset.NormalizeLogs(dataset.NormalizeOptions{
		ZeekDirectory: zeek, SuricataEVEPath: evePath, ZeekVersion: "8.0.10", SuricataVersion: "8.0.6", ObservedAt: observedAt,
		Run: observation.AnalysisRunOrigin{UID: "run", CaptureID: "ctu-13-1", ContentDigest: "sha256:" + strings.Repeat("a", 64)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].SchemaVersion != observation.SchemaVersionV1Alpha2 || got[0].EventTime.Year() != 2011 || !got[0].ObservedAt.Equal(observedAt) {
		t.Fatalf("observations = %#v", got)
	}
	if counts.ByLogType["zeek.conn"] != 1 || counts.ByLogType["suricata.eve"] != 1 || counts.Emitted != 1 || counts.Unsupported != 1 {
		t.Fatalf("counts = %#v", counts)
	}
}

func TestContentIdentityIgnoresFetchTimeAndZeekComparisonIgnoresOrder(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	content := filepath.Join(root, "content")
	actual := filepath.Join(root, "actual")
	expected := filepath.Join(root, "expected")
	for _, dir := range []string{content, actual, expected} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(content, "rules"), []byte("alert tcp any any -> any any"), 0o600); err != nil {
		t.Fatal(err)
	}
	status := filepath.Join(content, ".trawl-content-status.json")
	if err := os.WriteFile(status, []byte("first"), 0o600); err != nil {
		t.Fatal(err)
	}
	first, err := dataset.DigestTree(content)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(status, []byte("second"), 0o600); err != nil {
		t.Fatal(err)
	}
	second, err := dataset.DigestTree(content)
	if err != nil || first != second {
		t.Fatalf("content digests = %q/%q, error=%v", first, second, err)
	}
	one, two := `{"ts":1,"uid":"A"}`, `{"uid":"B","ts":2}`
	if err := os.WriteFile(filepath.Join(actual, "conn.log"), []byte(one+"\n"+two+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(expected, "conn.log"), []byte(two+"\n"+one+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	comparison, err := dataset.CompareZeekLogs(actual, expected)
	if err != nil || len(comparison.DifferingRecords) != 0 || comparison.ActualByLogType["conn"] != 2 {
		t.Fatalf("comparison = %#v, error=%v", comparison, err)
	}
}

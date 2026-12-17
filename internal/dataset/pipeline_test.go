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
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trawl.cloud/trawl/internal/dataset"
)

func TestPipelineWritesEnvelopeLabelsReportsAndAReproducibleManifest(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for _, directory := range []string{"zeek", "plain-zeek", "suricata", "content", "out"} {
		if err := os.MkdirAll(filepath.Join(root, directory), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	conn := `{"ts":1312969613.047277,"uid":"C1","community_id":"1:test","id.orig_h":"10.0.0.1","id.orig_p":12345,"id.resp_h":"198.51.100.2","id.resp_p":80,"proto":"tcp","duration":1.5,"conn_state":"SF"}` + "\n"
	for _, directory := range []string{"zeek", "plain-zeek"} {
		if err := os.WriteFile(filepath.Join(root, directory, "conn.log"), []byte(conn), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "suricata", "eve.json"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "content", "rules"), []byte("pinned"), 0o600); err != nil {
		t.Fatal(err)
	}
	labels := "StartTime,Dur,Proto,SrcAddr,Sport,Dir,DstAddr,Dport,Label,CommunityID\n" +
		"2011/08/10 09:46:53.047277,1.5,tcp,10.0.0.1,12345,->,198.51.100.2,80,From-Botnet,1:test\n"
	labelsPath := filepath.Join(root, "labels.binetflow")
	if err := os.WriteFile(labelsPath, []byte(labels), 0o600); err != nil {
		t.Fatal(err)
	}

	started := time.Date(2026, time.September, 29, 20, 0, 0, 0, time.UTC)
	result, err := dataset.RunPipeline(dataset.PipelineOptions{
		RunID: "pilot-1", CaptureID: "ctu-13-1", PcapObjectKey: "ctu-13/1/capture.pcap", PcapSHA256: strings.Repeat("a", 64),
		LabelsObjectKey: "ctu-13/1/labels.binetflow", LabelsSHA256: strings.Repeat("d", 64),
		ZeekDirectory: filepath.Join(root, "zeek"), PlainZeekDirectory: filepath.Join(root, "plain-zeek"),
		SuricataEVEPath: filepath.Join(root, "suricata", "eve.json"), ContentDirectory: filepath.Join(root, "content"),
		LabelsPath: labelsPath, OutputDirectory: filepath.Join(root, "out"), ZeekVersion: "8.0.10", SuricataVersion: "8.0.6",
		ZeekImage: "registry/zeek@sha256:" + strings.Repeat("b", 64), SuricataImage: "registry/suricata@sha256:" + strings.Repeat("c", 64),
		TrawlVersion: "pilot", TrawlCommit: "deadbeef", StartedAt: started, CompletedAt: started.Add(time.Minute), MatchTolerance: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Manifest.Counts.ByLogType["zeek.conn"] != 1 || result.Manifest.LabelReport.MatchRate != 1 || len(result.Manifest.ZeekComparison.DifferingRecords) != 0 {
		t.Fatalf("manifest = %#v", result.Manifest)
	}
	if len(result.Artifacts) != 5 || result.ManifestKey == "" {
		t.Fatalf("artifacts = %#v, manifest key = %q", result.Artifacts, result.ManifestKey)
	}
	var sample []dataset.LabelRow
	if err := json.Unmarshal(mustRead(t, filepath.Join(root, "out", "joined-sample.json")), &sample); err != nil {
		t.Fatal(err)
	}
	if len(sample) != 1 || sample[0].TrainingLabel != dataset.TrainingMalicious {
		t.Fatalf("sample = %#v", sample)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	value, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

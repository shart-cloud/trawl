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
	"strings"
	"testing"
	"time"

	"trawl.cloud/trawl/internal/dataset"
	"trawl.cloud/trawl/internal/observation"
)

func TestLabelJoinPrefersCommunityIDAndNeverCallsBackgroundOrUnmatchedBenign(t *testing.T) {
	t.Parallel()

	start := time.Date(2011, time.August, 10, 9, 46, 53, 0, time.UTC)
	observations := []observation.ObservationV1Alpha2{
		connectionEnvelope(t, "community", "1:exact", start),
		connectionEnvelope(t, "fallback", "", start.Add(20*time.Second)),
		connectionEnvelope(t, "background", "", start.Add(40*time.Second)),
		connectionEnvelope(t, "unmatched", "", start.Add(time.Hour)),
	}
	labels := []dataset.FlowLabel{
		{Start: start, End: start.Add(time.Second), Protocol: "udp", SourceIP: "203.0.113.1", DestinationIP: "203.0.113.2", CommunityID: "1:exact", SourceLabel: "From-Normal"},
		{Start: start.Add(19 * time.Second), End: start.Add(22 * time.Second), Protocol: "tcp", SourceIP: "198.51.100.2", SourcePort: 80, DestinationIP: "10.0.0.1", DestinationPort: 12345, SourceLabel: "From-Botnet-V1"},
		{Start: start.Add(39 * time.Second), End: start.Add(42 * time.Second), Protocol: "tcp", SourceIP: "10.0.0.1", SourcePort: 12345, DestinationIP: "198.51.100.2", DestinationPort: 80, SourceLabel: "Background"},
	}
	rows, report := dataset.JoinLabels("ctu-13-1", observations, labels, time.Second)
	wantLabels := []string{"benign", "malicious", "unknown", "unknown"}
	wantMethods := []string{"community_id", "five_tuple_time", "five_tuple_time", "none"}
	for i := range rows {
		if rows[i].TrainingLabel != wantLabels[i] || rows[i].MatchMethod != wantMethods[i] {
			t.Fatalf("row %d = %#v", i, rows[i])
		}
	}
	if report.TotalConnections != 4 || report.MatchedConnections != 3 || report.UnmatchedConnections != 1 || report.BackgroundAsUnknown != 1 || report.MatchRate != 0.75 {
		t.Fatalf("report = %#v", report)
	}
}

func TestCTUBinetflowUsesItsHeaderAndKeepsBackgroundAsSourceTruth(t *testing.T) {
	t.Parallel()

	input := strings.NewReader("StartTime,Dur,Proto,SrcAddr,Sport,Dir,DstAddr,Dport,State,sTos,dTos,TotPkts,TotBytes,SrcBytes,Label\n" +
		"2011/08/10 09:46:53.047277,1.500000,tcp,10.0.0.1,12345,  ->,198.51.100.2,80,CON,0,0,4,100,60,Background\n")
	labels, err := dataset.ReadCTUBinetflow(input)
	if err != nil {
		t.Fatalf("ReadCTUBinetflow() error = %v", err)
	}
	if len(labels) != 1 || labels[0].SourceLabel != "Background" || labels[0].DestinationPort != 80 || labels[0].End.Sub(labels[0].Start) != 1500*time.Millisecond {
		t.Fatalf("labels = %#v", labels)
	}
}

func TestCTUDestinationLabelsRemainUnknown(t *testing.T) {
	t.Parallel()

	start := time.Date(2011, time.August, 10, 9, 46, 53, 0, time.UTC)
	for _, sourceLabel := range []string{
		"flow=To-Botnet-TCP-Established",
		"flow=To-Normal-V42-Stribrek-TCP-Established",
	} {
		observations := []observation.ObservationV1Alpha2{connectionEnvelope(t, "destination", "1:exact", start)}
		labels := []dataset.FlowLabel{{
			Start: start.Add(-time.Second), End: start.Add(time.Second), Protocol: "tcp",
			SourceIP: "10.0.0.1", SourcePort: 12345, DestinationIP: "198.51.100.2", DestinationPort: 80,
			CommunityID: "1:exact", SourceLabel: sourceLabel,
		}}
		rows, _ := dataset.JoinLabels("ctu-13-1", observations, labels, time.Second)
		if rows[0].TrainingLabel != dataset.TrainingUnknown {
			t.Fatalf("%q classified as %q, want unknown", sourceLabel, rows[0].TrainingLabel)
		}
	}
}

func connectionEnvelope(t *testing.T, id, communityID string, at time.Time) observation.ObservationV1Alpha2 {
	t.Helper()
	sourcePort, destinationPort := int32(12345), int32(80)
	duration := 2.0
	base := &observation.Observation{
		ID: id, EventTime: at, ObservedAt: time.Date(2026, time.September, 29, 20, 0, 0, 0, time.UTC),
		Source: observation.Source{Kind: observation.SourceZeek, Version: "8.0.10"}, ObservationType: observation.TypeConnection,
		Flow: &observation.Flow{CommunityID: communityID, ZeekUID: "C-" + id, Protocol: "tcp",
			Source: observation.Endpoint{IP: "10.0.0.1", Port: &sourcePort}, Destination: observation.Endpoint{IP: "198.51.100.2", Port: &destinationPort}},
		Details: observation.Details{Connection: &observation.Connection{DurationSeconds: &duration}},
	}
	got, err := observation.NewAnalysisObservation(base, observation.AnalysisRunOrigin{
		UID: "run", CaptureID: "ctu-13-1", ContentDigest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	})
	if err != nil {
		t.Fatal(err)
	}
	return *got
}

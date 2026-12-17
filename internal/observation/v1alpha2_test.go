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

package observation

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestAnAnalysisOriginNeedsNoInventedTapOrObservationNode(t *testing.T) {
	t.Parallel()

	duration := 2.5
	base := &Observation{
		ID:              "offline-conn-1",
		EventTime:       time.Date(2011, time.August, 10, 9, 46, 53, 47277000, time.UTC),
		ObservedAt:      time.Date(2026, time.September, 29, 20, 0, 0, 0, time.UTC),
		Source:          Source{Kind: SourceZeek, Version: "8.0.10"},
		ObservationType: TypeConnection,
		Flow: &Flow{
			CommunityID: "1:test",
			ZeekUID:     "C1",
			Protocol:    "tcp",
			Source:      Endpoint{IP: "10.0.0.1"},
			Destination: Endpoint{IP: "198.51.100.2"},
		},
		Details: Details{Connection: &Connection{DurationSeconds: &duration}},
	}
	run := AnalysisRunOrigin{
		UID:           "pilot-20260929",
		CaptureID:     "ctu-13-1",
		ContentDigest: "sha256:" + strings.Repeat("a", 64),
	}

	got, err := NewAnalysisObservation(base, run)
	if err != nil {
		t.Fatalf("NewAnalysisObservation() error = %v", err)
	}
	if err := ValidateV1Alpha2(got); err != nil {
		t.Fatalf("analysis observation violates v1alpha2: %v", err)
	}
	if got.SchemaVersion != SchemaVersionV1Alpha2 || got.DeliveryMode != DeliveryReanalysis {
		t.Fatalf("version/mode = %q/%q", got.SchemaVersion, got.DeliveryMode)
	}
	if got.Origin.Kind != OriginAnalysisRun || got.Origin.AnalysisRun == nil || got.Origin.NetworkTap != nil {
		t.Fatalf("origin = %#v", got.Origin)
	}
	if !got.EventTime.Equal(base.EventTime) || !got.ObservedAt.Equal(base.ObservedAt) {
		t.Fatalf("timestamps changed: %s/%s", got.EventTime, got.ObservedAt)
	}
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), `"tap"`) || strings.Contains(string(encoded), `"node"`) {
		t.Fatalf("analysis observation invented live provenance: %s", encoded)
	}
}

func TestV1Alpha2RejectsMissingOrContradictoryOrigin(t *testing.T) {
	t.Parallel()

	valid, err := NewAnalysisObservation(&Observation{
		ID:              "offline-dns-1",
		EventTime:       time.Date(2020, time.January, 2, 3, 4, 5, 0, time.UTC),
		ObservedAt:      time.Date(2026, time.September, 29, 20, 0, 0, 0, time.UTC),
		Source:          Source{Kind: SourceZeek, Version: "8.0.10"},
		ObservationType: TypeDNS,
		Details:         Details{DNS: &DNS{Query: "example.test"}},
	}, AnalysisRunOrigin{
		UID: "run", CaptureID: "capture", ContentDigest: "sha256:" + strings.Repeat("b", 64),
	})
	if err != nil {
		t.Fatal(err)
	}

	cases := map[string]func(*ObservationV1Alpha2){
		"no origin member": func(o *ObservationV1Alpha2) {
			o.Origin.AnalysisRun = nil
		},
		"two origin members": func(o *ObservationV1Alpha2) {
			o.Origin.NetworkTap = &NetworkTapOrigin{
				Tap:    Tap{Namespace: "trawl-system", Name: "tap", UID: "tap-uid"},
				Target: Target{Node: "sensor-01"},
			}
		},
		"live mode on analysis": func(o *ObservationV1Alpha2) {
			o.DeliveryMode = DeliveryLive
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			copy := *valid
			mutate(&copy)
			if err := ValidateV1Alpha2(&copy); err == nil {
				t.Fatalf("v1alpha2 accepted %s", name)
			}
		})
	}
}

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
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/parquet-go/parquet-go"

	"trawl.cloud/trawl/internal/dataset"
	"trawl.cloud/trawl/internal/observation"
)

func TestAParquetRoundTripRetainsTheV1Alpha2EnvelopeAndOldPacketTime(t *testing.T) {
	t.Parallel()

	eventTime := time.Date(2011, time.August, 10, 9, 46, 53, 47277000, time.UTC)
	observedAt := time.Date(2026, time.September, 29, 20, 0, 0, 0, time.UTC)
	base := &observation.Observation{
		ID: "conn-1", EventTime: eventTime, ObservedAt: observedAt,
		Source:          observation.Source{Kind: observation.SourceZeek, Version: "8.0.10"},
		ObservationType: observation.TypeConnection,
		Flow: &observation.Flow{CommunityID: "1:test", ZeekUID: "C1",
			Source: observation.Endpoint{IP: "10.0.0.1"}, Destination: observation.Endpoint{IP: "198.51.100.2"}},
		Details: observation.Details{Connection: &observation.Connection{}},
	}
	envelope, err := observation.NewAnalysisObservation(base, observation.AnalysisRunOrigin{
		UID: "run-1", CaptureID: "ctu-13-1", ContentDigest: "sha256:" + strings.Repeat("a", 64),
	})
	if err != nil {
		t.Fatal(err)
	}
	row, err := dataset.NewEnvelopeRow("ctu-13-1", envelope)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := dataset.WriteEnvelopeParquet(&output, []dataset.EnvelopeRow{row}); err != nil {
		t.Fatal(err)
	}
	reader := parquet.NewGenericReader[dataset.EnvelopeRow](bytes.NewReader(output.Bytes()))
	defer func() { _ = reader.Close() }()
	rows := make([]dataset.EnvelopeRow, 1)
	n, err := reader.Read(rows)
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	if n != 1 || rows[0].EventTimeUnixNano != eventTime.UnixNano() || rows[0].DeliveryMode != "Reanalysis" {
		t.Fatalf("row = %#v", rows)
	}
	var decoded observation.ObservationV1Alpha2
	if err := json.Unmarshal([]byte(rows[0].EnvelopeJSON), &decoded); err != nil {
		t.Fatal(err)
	}
	if err := observation.ValidateV1Alpha2(&decoded); err != nil || !decoded.EventTime.Equal(eventTime) || !decoded.ObservedAt.Equal(observedAt) {
		t.Fatalf("retained envelope = %#v, validation = %v", decoded, err)
	}
}

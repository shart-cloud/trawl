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

// Package dataset turns offline analyzer output into private, reproducible
// training artifacts. It intentionally imports no live policy or event-worker
// package.
package dataset

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"trawl.cloud/trawl/internal/observation"
)

// EnvelopeRow preserves the complete normative envelope while exposing common
// scan columns. EnvelopeJSON is v1alpha2, not a lookalike dataset schema.
type EnvelopeRow struct {
	CaptureID          string `parquet:"capture_id"`
	DeliveryMode       string `parquet:"delivery_mode"`
	SchemaVersion      string `parquet:"schema_version"`
	ObservationID      string `parquet:"observation_id"`
	EventTime          string `parquet:"event_time"`
	EventTimeUnixNano  int64  `parquet:"event_time_unix_nano"`
	ObservedAt         string `parquet:"observed_at"`
	ObservedAtUnixNano int64  `parquet:"observed_at_unix_nano"`
	SourceKind         string `parquet:"source_kind"`
	SourceVersion      string `parquet:"source_version"`
	ObservationType    string `parquet:"observation_type"`
	CommunityID        string `parquet:"community_id"`
	ZeekUID            string `parquet:"zeek_uid"`
	EnvelopeJSON       string `parquet:"envelope_json"`
}

// NewEnvelopeRow validates before serialization so a Parquet row can never be
// the first place an invalid envelope becomes durable.
func NewEnvelopeRow(captureID string, envelope *observation.ObservationV1Alpha2) (EnvelopeRow, error) {
	if strings.TrimSpace(captureID) == "" {
		return EnvelopeRow{}, errors.New("capture ID is required")
	}
	if err := observation.ValidateV1Alpha2(envelope); err != nil {
		return EnvelopeRow{}, err
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		return EnvelopeRow{}, fmt.Errorf("encoding normalized envelope: %w", err)
	}
	row := EnvelopeRow{
		CaptureID:          captureID,
		DeliveryMode:       string(envelope.DeliveryMode),
		SchemaVersion:      envelope.SchemaVersion,
		ObservationID:      envelope.ID,
		EventTime:          envelope.EventTime.UTC().Format(time.RFC3339Nano),
		EventTimeUnixNano:  envelope.EventTime.UnixNano(),
		ObservedAt:         envelope.ObservedAt.UTC().Format(time.RFC3339Nano),
		ObservedAtUnixNano: envelope.ObservedAt.UnixNano(),
		SourceKind:         string(envelope.Source.Kind),
		SourceVersion:      envelope.Source.Version,
		ObservationType:    string(envelope.ObservationType),
		EnvelopeJSON:       string(encoded),
	}
	if envelope.Flow != nil {
		row.CommunityID = envelope.Flow.CommunityID
		row.ZeekUID = envelope.Flow.ZeekUID
	}
	return row, nil
}

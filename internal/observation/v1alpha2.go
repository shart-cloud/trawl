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
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"trawl.cloud/trawl/internal/sanitize"
)

// SchemaVersionV1Alpha2 is the first observation contract that can state a
// truthful offline origin without weakening v1alpha1's live tap guarantee.
const SchemaVersionV1Alpha2 = "trawl.observation/v1alpha2"

// DeliveryMode distinguishes first-pass live analysis from analysis of stored
// packets. V1alpha2 makes it explicit rather than inferring it from delay.
type DeliveryMode string

const (
	DeliveryLive       DeliveryMode = "Live"
	DeliveryReanalysis DeliveryMode = "Reanalysis"
)

// OriginKind discriminates the two truthful provenance shapes.
type OriginKind string

const (
	OriginNetworkTap  OriginKind = "NetworkTap"
	OriginAnalysisRun OriginKind = "AnalysisRun"
)

// NetworkTapOrigin preserves the v1alpha1 provenance guarantee for live data.
type NetworkTapOrigin struct {
	Tap    Tap    `json:"tap"`
	Target Target `json:"target"`
}

// AnalysisRunOrigin identifies an offline delivery and the exact analyzer
// content used. Target is optional because an external capture often contains
// no trustworthy physical observation location.
type AnalysisRunOrigin struct {
	UID           string  `json:"uid"`
	CaptureID     string  `json:"capture_id"`
	ContentDigest string  `json:"content_digest"`
	Target        *Target `json:"target,omitempty"`
}

// Origin contains exactly one provenance member selected by Kind.
type Origin struct {
	Kind        OriginKind         `json:"kind"`
	NetworkTap  *NetworkTapOrigin  `json:"network_tap,omitempty"`
	AnalysisRun *AnalysisRunOrigin `json:"analysis_run,omitempty"`
}

// ObservationV1Alpha2 is a new normative envelope, rather than an in-place
// relaxation of v1alpha1. Live producers remain on v1alpha1 until every live
// consumer has an explicit dual-reader migration.
type ObservationV1Alpha2 struct {
	SchemaVersion string       `json:"schema_version"`
	ID            string       `json:"id"`
	EventTime     time.Time    `json:"event_time"`
	ObservedAt    time.Time    `json:"observed_at"`
	DeliveryMode  DeliveryMode `json:"delivery_mode"`
	Origin        Origin       `json:"origin"`
	Source        Source       `json:"source"`

	ObservationType ObservationType `json:"observation_type"`
	Flow            *Flow           `json:"flow,omitempty"`
	Details         Details         `json:"details"`
}

// NewAnalysisObservation converts normalized analyzer output into the offline
// v1alpha2 envelope. It preserves source evidence and timestamps verbatim and
// supplies only the run provenance the caller actually knows.
func NewAnalysisObservation(base *Observation, run AnalysisRunOrigin) (*ObservationV1Alpha2, error) {
	if base == nil {
		return nil, errors.New("analysis observation is nil")
	}
	out := &ObservationV1Alpha2{
		SchemaVersion:   SchemaVersionV1Alpha2,
		ID:              base.ID,
		EventTime:       base.EventTime,
		ObservedAt:      base.ObservedAt,
		DeliveryMode:    DeliveryReanalysis,
		Origin:          Origin{Kind: OriginAnalysisRun, AnalysisRun: &run},
		Source:          base.Source,
		ObservationType: base.ObservationType,
		Flow:            base.Flow,
		Details:         base.Details,
	}
	if err := NormalizeV1Alpha2(out); err != nil {
		return nil, err
	}
	return out, nil
}

// NormalizeV1Alpha2 enforces consistency that JSON Schema cannot express
// conveniently without duplicating Go's subtype vocabulary.
func NormalizeV1Alpha2(obs *ObservationV1Alpha2) error {
	if obs == nil {
		return errors.New("observation is nil")
	}
	obs.SchemaVersion = SchemaVersionV1Alpha2
	inferred, exactlyOne := obs.Details.TypeOf()
	if !exactlyOne {
		return errors.New("observation details must contain exactly one subtype body")
	}
	if obs.ObservationType == "" {
		obs.ObservationType = inferred
	}
	if obs.ObservationType != inferred {
		return fmt.Errorf("observation_type %q does not match the %q details body", obs.ObservationType, inferred)
	}
	if obs.EventTime.IsZero() {
		return errors.New("observation has no event time")
	}
	if obs.ObservedAt.IsZero() {
		return errors.New("observation has no observation time")
	}
	return nil
}

//go:embed observation-v1alpha2.schema.json
var schemaV1Alpha2JSON []byte

var (
	compiledV1Alpha2Once sync.Once
	compiledV1Alpha2     *jsonschema.Schema
	errCompileV1Alpha2   error
)

// SchemaV1Alpha2 returns the compiled second-version schema.
func SchemaV1Alpha2() (*jsonschema.Schema, error) {
	compiledV1Alpha2Once.Do(func() {
		var v1alpha1Doc any
		if err := json.Unmarshal(schemaJSON, &v1alpha1Doc); err != nil {
			errCompileV1Alpha2 = sanitize.Errorf("parsing v1alpha1 observation schema: %v", err)
			return
		}
		var doc any
		if err := json.Unmarshal(schemaV1Alpha2JSON, &doc); err != nil {
			errCompileV1Alpha2 = sanitize.Errorf("parsing v1alpha2 observation schema: %v", err)
			return
		}
		compiler := jsonschema.NewCompiler()
		if err := compiler.AddResource("https://trawl.cloud/schemas/observation/v1alpha1.json", v1alpha1Doc); err != nil {
			errCompileV1Alpha2 = sanitize.Errorf("registering v1alpha1 observation schema: %v", err)
			return
		}
		const url = "https://trawl.cloud/schemas/observation/v1alpha2.json"
		if err := compiler.AddResource(url, doc); err != nil {
			errCompileV1Alpha2 = sanitize.Errorf("registering v1alpha2 observation schema: %v", err)
			return
		}
		compiledV1Alpha2, errCompileV1Alpha2 = compiler.Compile(url)
	})
	return compiledV1Alpha2, errCompileV1Alpha2
}

// SchemaV1Alpha2JSON returns a copy of the embedded normative schema.
func SchemaV1Alpha2JSON() []byte {
	out := make([]byte, len(schemaV1Alpha2JSON))
	copy(out, schemaV1Alpha2JSON)
	return out
}

// ValidateV1Alpha2 checks internal consistency and the normative schema.
func ValidateV1Alpha2(obs *ObservationV1Alpha2) error {
	if err := NormalizeV1Alpha2(obs); err != nil {
		return err
	}
	schema, err := SchemaV1Alpha2()
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(obs)
	if err != nil {
		return sanitize.Errorf("encoding v1alpha2 observation: %v", err)
	}
	var doc any
	if err := json.Unmarshal(encoded, &doc); err != nil {
		return sanitize.Errorf("re-decoding v1alpha2 observation: %v", err)
	}
	if err := schema.Validate(doc); err != nil {
		return fmt.Errorf("observation does not satisfy %s: %s", SchemaVersionV1Alpha2, schemaLocations(err))
	}
	return nil
}

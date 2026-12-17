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
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"trawl.cloud/trawl/internal/audit"
)

const (
	MarkerAuthorized      = "authorized"
	MarkerAudited         = "audited"
	MarkerInputSealed     = "input-sealed"
	MarkerArchiveComplete = "archive-complete"
	MarkerArchiveFailed   = "archive-failed"
)

// AuditGate applies ADR-0018's evidence decision without exposing ledger
// credentials to the worker. The marker is written only after the mTLS sink
// confirms durable commit, making authorization a real gate.
type AuditGate struct {
	Committer        audit.Committer
	RunID, CaptureID string
	Directory        string
	Now              func() time.Time
}

func (gate AuditGate) Authorize(ctx context.Context) error {
	if err := gate.commit(ctx, audit.DecisionAllowed); err != nil {
		return err
	}
	return gate.writeMarker(MarkerAuthorized)
}

func (gate AuditGate) CommitOutcome(ctx context.Context, decision string) error {
	if decision != audit.DecisionSucceeded && decision != audit.DecisionFailed {
		return errors.New("dataset outcome must be succeeded or failed")
	}
	if err := gate.commit(ctx, decision); err != nil {
		return err
	}
	return gate.writeMarker(MarkerAudited)
}

func (gate AuditGate) commit(ctx context.Context, decision string) error {
	if gate.Committer == nil || gate.RunID == "" || gate.CaptureID == "" || gate.Directory == "" {
		return errors.New("dataset audit gate is not configured")
	}
	now := time.Now().UTC()
	if gate.Now != nil {
		now = gate.Now().UTC()
	}
	record := audit.Record{
		SchemaVersion: audit.SchemaVersion, RecordedAt: now,
		Action: audit.ActionDatasetRun, Decision: decision, Reason: "DatasetRun" + decision,
		Actor:       audit.Actor{Username: "system:trawl:dataset-pilot"},
		Resource:    audit.Resource{Group: "trawl.observation", Kind: "AnalysisRun", Name: gate.RunID, UID: gate.RunID},
		InitiatedBy: gate.CaptureID,
		StableKey:   audit.StableKeyForAutomatic(audit.ActionDatasetRun, gate.RunID, decision),
	}
	_, err := gate.Committer.Commit(ctx, record)
	return err
}

func (gate AuditGate) writeMarker(name string) error {
	if err := os.MkdirAll(gate.Directory, 0o700); err != nil {
		return err
	}
	path := filepath.Join(gate.Directory, name)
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

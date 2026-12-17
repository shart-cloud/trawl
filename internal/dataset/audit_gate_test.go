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
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"trawl.cloud/trawl/internal/audit"
	"trawl.cloud/trawl/internal/dataset"
)

type auditRecorder struct {
	records []audit.Record
	err     error
}

func (recorder *auditRecorder) Commit(_ context.Context, record audit.Record) (audit.CommitResult, error) {
	recorder.records = append(recorder.records, record)
	return audit.CommitResult{Result: audit.ResultSuccess}, recorder.err
}

func TestDatasetAuditGateAuthorizesBeforeWorkAndCommitsTheOutcome(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	recorder := &auditRecorder{}
	gate := dataset.AuditGate{Committer: recorder, RunID: "run-1", CaptureID: "capture-1", Directory: directory, Now: func() time.Time { return time.Unix(1, 0).UTC() }}
	if err := gate.Authorize(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(directory, dataset.MarkerAuthorized)); err != nil {
		t.Fatalf("authorization marker absent: %v", err)
	}
	if err := gate.CommitOutcome(context.Background(), audit.DecisionSucceeded); err != nil {
		t.Fatal(err)
	}
	if len(recorder.records) != 2 || recorder.records[0].Decision != audit.DecisionAllowed || recorder.records[1].Decision != audit.DecisionSucceeded {
		t.Fatalf("records = %#v", recorder.records)
	}
	if recorder.records[0].StableKey == recorder.records[1].StableKey {
		t.Fatal("intent and outcome share an idempotency key")
	}
}

func TestDatasetAuditGateDoesNotAuthorizeWhenTheLedgerCannotCommit(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	gate := dataset.AuditGate{Committer: &auditRecorder{err: errors.New("ledger unavailable")}, RunID: "run-1", CaptureID: "capture-1", Directory: directory}
	if err := gate.Authorize(context.Background()); err == nil {
		t.Fatal("unavailable ledger authorized a dataset run")
	}
	if _, err := os.Stat(filepath.Join(directory, dataset.MarkerAuthorized)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("authorization marker exists after failed commit: %v", err)
	}
}

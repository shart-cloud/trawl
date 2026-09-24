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

// Package loki reads Suricata alerts back out of the observation pipeline.
//
// The pipeline writes each observation with its observed_at as the Loki
// timestamp. This is Trawl's pipeline-entry clock, while event_time remains
// the occurrence clock for investigation (ADR-0008). Delivery can still be
// delayed or tied, so resuming overlaps and suppresses by stable identity.
package loki

import (
	"encoding/json"
	"time"
)

// Cursor is the resume position in the alert stream.
//
// It holds a high-water mark and the identities handled near it. Both are
// needed and neither is sufficient: the mark alone cannot distinguish the
// several alerts Suricata writes at one timestamp, and identities alone give
// nothing to query from.
//
// The zero value is a cursor that has seen nothing.
type Cursor struct {
	// Timestamp is the newest pipeline-entry time handled so far. It only
	// moves forward; a delayed write with an older timestamp cannot drag the
	// resume point back into a widening window.
	Timestamp time.Time

	// Handled identities, mapped to the pipeline-entry time they carried so the set can
	// be pruned to the overlap window rather than growing without bound.
	seen map[string]time.Time
}

// Advance records that a record at this time and ID has been handled.
func (c *Cursor) Advance(at time.Time, id string) {
	if c.seen == nil {
		c.seen = map[string]time.Time{}
	}
	c.seen[id] = at

	if at.After(c.Timestamp) {
		c.Timestamp = at
	}
}

// Handled says whether this record has already been processed.
//
// Identity, not time, is what decides. "Older than the cursor" cannot mean
// "already handled": the reason the query overlaps at all is that a record with
// an older pipeline timestamp can be written after a newer one, and treating age as
// proof of handling would discard exactly the alerts the overlap exists to
// catch.
func (c Cursor) Handled(id string) bool {
	_, ok := c.seen[id]
	return ok
}

// Resume returns where the next query should start and whether coverage was
// broken getting there.
//
// The gap is the important half. A worker that cannot read what it missed can
// still be correct about it, and saying so is what separates "the network was
// quiet" from "nobody was looking". Both produce no captures; only one is a
// reason to go and look elsewhere for the evidence.
func (c Cursor) Resume(now time.Time, overlap, maxLookback time.Duration) (time.Time, bool) {
	floor := now.Add(-maxLookback)

	// A cursor that has seen nothing carries the zero time. Querying from there
	// asks Loki for every record since year one, which it either refuses or
	// answers ruinously.
	if c.Timestamp.IsZero() {
		return floor, true
	}

	start := c.QueryStart(overlap)
	if start.Before(floor) {
		// Older than Loki is likely to still hold. Resuming from the stale
		// position would query a window already dropped, return nothing, and
		// look like quiet traffic rather than lost coverage.
		return floor, true
	}
	return start, false
}

// QueryStart is where the next range query should begin, ignoring bounds.
func (c Cursor) QueryStart(overlap time.Duration) time.Time {
	return c.Timestamp.Add(-overlap)
}

// Lag is the age of the newest handled alert. A quiet source can produce a
// large value even when polling is healthy; use poll success and source-gap
// status to judge worker liveness.
func (c Cursor) Lag(now time.Time) time.Duration {
	if c.Timestamp.IsZero() {
		return 0
	}
	return now.Sub(c.Timestamp)
}

// persistedCursor is the on-disk shape.
//
// The identity set is unexported, so without an explicit encoding it would be
// dropped silently on save. That failure would be invisible until a restart,
// when the first overlap re-delivers records already handled and every one of
// them re-triggers its policy - restarting the worker would manufacture
// duplicate captures, which is what the cursor exists to prevent.
const cursorClock = "observed_at"

type persistedCursor struct {
	Clock     string               `json:"clock"`
	Timestamp time.Time            `json:"timestamp"`
	Seen      map[string]time.Time `json:"seen,omitempty"`
}

// MarshalJSON encodes the cursor for persistence.
func (c Cursor) MarshalJSON() ([]byte, error) {
	return json.Marshal(persistedCursor{Clock: cursorClock, Timestamp: c.Timestamp, Seen: c.seen})
}

// UnmarshalJSON restores a persisted cursor.
func (c *Cursor) UnmarshalJSON(data []byte) error {
	var p persistedCursor
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	// An untagged cursor used event_time. Reusing that high-water mark after
	// the pipeline clock changed could skip late observations. Reset to the
	// bounded lookback; Resume reports the uncovered gap.
	if p.Clock != cursorClock {
		*c = Cursor{seen: map[string]time.Time{}}
		return nil
	}
	c.Timestamp = p.Timestamp
	c.seen = p.Seen
	if c.seen == nil {
		c.seen = map[string]time.Time{}
	}
	return nil
}

// Prune drops identities outside the query overlap. The overlap measures
// delivery disorder and must be sized independently of occurrence lateness.
// Keeping the identities longer would grow the persisted ConfigMap without
// making a finite query page any more complete.
func (c *Cursor) Prune(overlap time.Duration) {
	cutoff := c.Timestamp.Add(-overlap)
	for id, at := range c.seen {
		if at.Before(cutoff) {
			delete(c.seen, id)
		}
	}
}

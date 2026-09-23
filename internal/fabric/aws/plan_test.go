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

package aws

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
)

func TestAnEmptyAWSGraphStartsWithOneOwnedFilter(t *testing.T) {
	desired := referenceDesired()

	mutation, complete, err := NextMutation(desired, Observation{}, false)
	if err != nil {
		t.Fatalf("planning empty graph: %v", err)
	}
	if complete {
		t.Fatal("empty graph reported complete")
	}
	if mutation.Verb != VerbCreate || mutation.Kind != KindFilter || mutation.LogicalKey != "filter" {
		t.Fatalf("mutation = %#v, want create filter", mutation)
	}
	if mutation.ClientToken == "" {
		t.Error("create filter has no idempotency token")
	}
	if got := mutation.Tags[TagUID]; got != desired.UID {
		t.Errorf("UID tag = %q, want %q", got, desired.UID)
	}
	if got := mutation.Tags[TagManagedBy]; got != ManagedByValue {
		t.Errorf("managed-by tag = %q, want %q", got, ManagedByValue)
	}

	again, _, err := NextMutation(desired, Observation{}, false)
	if err != nil {
		t.Fatalf("replanning empty graph: %v", err)
	}
	if again.ClientToken != mutation.ClientToken {
		t.Errorf("client token changed across retry: %q -> %q", mutation.ClientToken, again.ClientToken)
	}
}

func TestBothDirectionBuildsAllFourFullPacketRulesBeforeAnySession(t *testing.T) {
	desired := referenceDesired()
	observed := Observation{Filters: []Filter{{ID: "tmf-0123456789abcdef0", Tags: desired.ownershipTags()}}}
	want := []struct {
		key       string
		direction Direction
		version   int
		cidr      string
		number    int32
	}{
		{"rule/ingress/ipv4", DirectionIngress, 4, allIPv4CIDR, 100},
		{"rule/ingress/ipv6", DirectionIngress, 6, allIPv6CIDR, 101},
		{"rule/egress/ipv4", DirectionEgress, 4, allIPv4CIDR, 100},
		{"rule/egress/ipv6", DirectionEgress, 6, allIPv6CIDR, 101},
	}

	for _, step := range want {
		mutation, complete, err := NextMutation(desired, observed, false)
		if err != nil {
			t.Fatalf("planning %s: %v", step.key, err)
		}
		if complete {
			t.Fatalf("graph reported complete before %s", step.key)
		}
		if mutation.Kind != KindRule || mutation.LogicalKey != step.key {
			t.Fatalf("mutation = %#v, want rule %s", mutation, step.key)
		}
		if mutation.Direction != step.direction || mutation.IPVersion != step.version ||
			mutation.SourceCIDR != step.cidr || mutation.TargetCIDR != step.cidr ||
			mutation.RuleNumber != step.number {
			t.Errorf("rule mutation = %#v, want %s full-packet rule", mutation, step.key)
		}
		observed.Rules = append(observed.Rules, Rule{
			ID: "tmfr-" + step.key, FilterID: observed.Filters[0].ID,
			Direction: step.direction, IPVersion: step.version, RuleNumber: step.number,
			SourceCIDR: step.cidr, TargetCIDR: step.cidr, Accept: true,
			Tags: desired.ownershipTags(),
		})
	}
}

func TestACompleteFilterCreatesOneFullPacketSessionForTheFirstSortedSource(t *testing.T) {
	desired := referenceDesired()
	desired.Sources = []string{"eni-bbbbbbbbbbbbbbbbb", "eni-aaaaaaaaaaaaaaaaa"}
	observed := matchingFilterAndRules(desired)

	mutation, complete, err := NextMutation(desired, observed, false)
	if err != nil {
		t.Fatalf("planning sessions: %v", err)
	}
	if complete {
		t.Fatal("graph without sessions reported complete")
	}
	if mutation.Kind != KindSession || mutation.Verb != VerbCreate {
		t.Fatalf("mutation = %#v, want create session", mutation)
	}
	if mutation.LogicalKey != "session/eni-aaaaaaaaaaaaaaaaa" ||
		mutation.SourceID != "eni-aaaaaaaaaaaaaaaaa" {
		t.Errorf("session identity = %q/%q, want first sorted ENI", mutation.LogicalKey, mutation.SourceID)
	}
	if mutation.FilterID != observed.Filters[0].ID || mutation.TargetID != desired.TargetID {
		t.Errorf("session dependencies = filter %q target %q", mutation.FilterID, mutation.TargetID)
	}
	if mutation.SessionNumber != 1 {
		t.Errorf("session number = %d, want 1", mutation.SessionNumber)
	}
}

func TestAnExternalSessionOnARequestedSourcePreventsEveryMutation(t *testing.T) {
	desired := referenceDesired()
	observed := Observation{ExternalSessions: []Session{{
		ID: "tms-external", SourceID: desired.Sources[0], Number: 1,
	}}}

	mutation, complete, err := NextMutation(desired, observed, false)
	if !errors.Is(err, ErrExternalSourceConflict) {
		t.Fatalf("error = %v, want ExternalSourceConflict", err)
	}
	if complete {
		t.Fatal("externally contended graph reported complete")
	}
	if !reflect.DeepEqual(mutation, Mutation{}) {
		t.Errorf("planned mutation despite external session: %#v", mutation)
	}
}

func TestDeletionRemovesSessionsThenRulesThenFilterOneAtATime(t *testing.T) {
	desired := referenceDesired()
	observed := matchingFilterAndRules(desired)
	observed.Sessions = []Session{{
		ID: "tms-0123456789abcdef0", SourceID: desired.Sources[0],
		TargetID: desired.TargetID, FilterID: observed.Filters[0].ID, Number: 1,
		Tags: desired.ownershipTags(),
	}}

	mutation, complete, err := NextMutation(desired, observed, true)
	if err != nil || complete {
		t.Fatalf("planning session deletion: complete=%v err=%v", complete, err)
	}
	if mutation.Verb != VerbDelete || mutation.Kind != KindSession ||
		mutation.ProviderID != observed.Sessions[0].ID {
		t.Fatalf("first deletion = %#v, want session", mutation)
	}

	observed.Sessions = nil
	mutation, complete, err = NextMutation(desired, observed, true)
	if err != nil || complete {
		t.Fatalf("planning rule deletion: complete=%v err=%v", complete, err)
	}
	if mutation.Verb != VerbDelete || mutation.Kind != KindRule || mutation.ProviderID == "" {
		t.Fatalf("second deletion = %#v, want rule", mutation)
	}

	observed.Rules = nil
	mutation, complete, err = NextMutation(desired, observed, true)
	if err != nil || complete {
		t.Fatalf("planning filter deletion: complete=%v err=%v", complete, err)
	}
	if mutation.Verb != VerbDelete || mutation.Kind != KindFilter ||
		mutation.ProviderID != observed.Filters[0].ID {
		t.Fatalf("final deletion = %#v, want filter", mutation)
	}

	observed.Filters = nil
	mutation, complete, err = NextMutation(desired, observed, true)
	if err != nil || !complete || !reflect.DeepEqual(mutation, Mutation{}) {
		t.Fatalf("empty deletion plan = %#v complete=%v err=%v", mutation, complete, err)
	}
}

func TestDriftedSessionIsRemovedBeforeItsReplacementIsCreated(t *testing.T) {
	desired := referenceDesired()
	observed := matchingFilterAndRules(desired)
	observed.Sessions = []Session{{
		ID: "tms-drifted", SourceID: desired.Sources[0], TargetID: "tmt-wrong",
		FilterID: observed.Filters[0].ID, Number: 1, Tags: desired.ownershipTags(),
	}}

	mutation, complete, err := NextMutation(desired, observed, false)
	if err != nil || complete {
		t.Fatalf("planning drift repair: complete=%v err=%v", complete, err)
	}
	if mutation.Verb != VerbDelete || mutation.Kind != KindSession || mutation.ProviderID != "tms-drifted" {
		t.Fatalf("drift repair = %#v, want delete drifted session", mutation)
	}
}

func TestOrphanedOwnedResourcesAreRemovedBeforeReplacingAMissingFilter(t *testing.T) {
	desired := referenceDesired()
	observed := Observation{Sessions: []Session{{
		ID: "tms-orphaned", SourceID: desired.Sources[0], TargetID: desired.TargetID,
		FilterID: "tmf-deleted", Number: 1, Tags: desired.ownershipTags(),
	}}}

	mutation, complete, err := NextMutation(desired, observed, false)
	if err != nil || complete {
		t.Fatalf("planning orphan cleanup: complete=%v err=%v", complete, err)
	}
	if mutation.Verb != VerbDelete || mutation.Kind != KindSession || mutation.ProviderID != "tms-orphaned" {
		t.Fatalf("orphan cleanup = %#v, want delete session before new filter", mutation)
	}
}

func TestObservedDirectionRequiresACompleteUnambiguousFullPacketRuleSet(t *testing.T) {
	desired := referenceDesired()
	observed := matchingFilterAndRules(desired)
	if got := ObservedDirection(observed); got != DirectionBoth {
		t.Fatalf("observed direction = %q, want Both", got)
	}

	observed.Rules = observed.Rules[:2]
	if got := ObservedDirection(observed); got != DirectionIngress {
		t.Fatalf("observed direction = %q, want Ingress", got)
	}

	observed.Rules[0].Protocol = new(int32)
	if got := ObservedDirection(observed); got != "" {
		t.Fatalf("narrowed rules reported direction %q", got)
	}
}

func TestAnOvergrownOwnedGraphIsReportedAmbiguousInsteadOfOverflowingStatus(t *testing.T) {
	desired := referenceDesired()
	observed := Observation{Filters: []Filter{{ID: "tmf-owned"}}}
	for i := range 64 {
		observed.Sessions = append(observed.Sessions, Session{ID: fmt.Sprintf("tms-%02d", i)})
	}

	mutation, complete, err := NextMutation(desired, observed, false)
	if !errors.Is(err, ErrAmbiguousOwnedGraph) || complete || !reflect.DeepEqual(mutation, Mutation{}) {
		t.Fatalf("overgrown graph: mutation=%#v complete=%v err=%v", mutation, complete, err)
	}
}

func matchingFilterAndRules(desired Desired) Observation {
	filter := Filter{ID: "tmf-0123456789abcdef0", Tags: desired.ownershipTags()}
	observed := Observation{Filters: []Filter{filter}}
	for _, want := range desiredRules(desired.Direction) {
		observed.Rules = append(observed.Rules, Rule{
			ID: "tmfr-" + want.logicalKey, FilterID: filter.ID,
			Direction: want.direction, IPVersion: want.ipVersion, RuleNumber: want.ruleNumber,
			SourceCIDR: want.cidr, TargetCIDR: want.cidr, Accept: true,
			Tags: desired.ownershipTags(),
		})
	}
	return observed
}

func referenceDesired() Desired {
	return Desired{
		UID:       "df366429-a697-43aa-bb52-4c4f51fc983f",
		Namespace: "trawl-system",
		Name:      "workload-a",
		AccountID: "123456789012",
		Region:    "us-east-2",
		Sources:   []string{"eni-0123456789abcdef0"},
		TargetID:  "tmt-0123456789abcdef0",
		Direction: DirectionBoth,
	}
}

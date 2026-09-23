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

package controller

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	trawlv1alpha1 "trawl.cloud/trawl/api/v1alpha1"
	awsfabric "trawl.cloud/trawl/internal/fabric/aws"
	"trawl.cloud/trawl/internal/status"
)

func TestAWSReconcileAuditsOneMutationAndWaitsForReadBackBeforeActive(t *testing.T) {
	mirror := awsMirror("aws-mirror", "uid-aws-mirror")
	fixture := newMirrorFixture(t, mirror)
	steps := []string{}
	fixture.ledger.steps = &steps
	provider := &fakeAWSProvider{observation: emptyAWSObservation(mirror), steps: &steps}
	fixture.reconciler.AWS = provider

	// The first pass proves dependencies and takes the cleanup guard. It does
	// not combine that Kubernetes write with an external provider mutation.
	fixture.reconcile(t, mirror.Name)
	if len(provider.mutations) != 0 {
		t.Fatalf("mutations before finalizer persisted = %#v", provider.mutations)
	}

	fixture.reconcile(t, mirror.Name)
	if len(provider.mutations) != 1 || provider.mutations[0].Kind != awsfabric.KindFilter {
		t.Fatalf("mutations = %#v, want one filter create", provider.mutations)
	}
	wantSteps := []string{"audit:allowed", "aws:Create:TrafficMirrorFilter", "audit:succeeded"}
	if len(steps) != len(wantSteps) {
		t.Fatalf("steps = %v, want %v", steps, wantSteps)
	}
	for i := range wantSteps {
		if steps[i] != wantSteps[i] {
			t.Fatalf("steps = %v, want %v", steps, wantSteps)
		}
	}
	got := fixture.read(t, mirror.Name)
	if got.Status.Phase == trawlv1alpha1.PortMirrorActive {
		t.Fatal("write response was reported Active before a matching provider read")
	}
}

func TestAWSReconcileMakesNoProviderWriteWhenTheAuditIntentCannotCommit(t *testing.T) {
	mirror := awsMirror("aws-audit-down", "uid-aws-audit-down")
	mirror.Finalizers = []string{portMirrorFinalizer}
	fixture := newMirrorFixture(t, mirror)
	fixture.ledger.err = errors.New("ledger unavailable")
	provider := &fakeAWSProvider{observation: emptyAWSObservation(mirror)}
	fixture.reconciler.AWS = provider

	fixture.reconcile(t, mirror.Name)

	if len(provider.mutations) != 0 {
		t.Fatalf("provider mutations = %#v, want none when audit is unavailable", provider.mutations)
	}
	got := fixture.read(t, mirror.Name)
	if got.Status.Phase != trawlv1alpha1.PortMirrorError {
		t.Errorf("phase = %q, want Error", got.Status.Phase)
	}
}

func TestAWSMirrorBecomesActiveOnlyFromACompleteProviderObservation(t *testing.T) {
	mirror := awsMirror("aws-active", "uid-aws-active")
	mirror.Finalizers = []string{portMirrorFinalizer}
	fixture := newMirrorFixture(t, mirror)
	desired := desiredAWS(mirror)
	observed := completeAWSObservation(desired)
	provider := &fakeAWSProvider{observation: observed}
	fixture.reconciler.AWS = provider

	fixture.reconcile(t, mirror.Name)

	if len(provider.mutations) != 0 {
		t.Fatalf("matching graph produced mutations: %#v", provider.mutations)
	}
	got := fixture.read(t, mirror.Name)
	if got.Status.Phase != trawlv1alpha1.PortMirrorActive {
		t.Fatalf("phase = %q, want Active", got.Status.Phase)
	}
	if got.Status.ProviderIdentity != "aws/123456789012/us-east-2" {
		t.Errorf("provider identity = %q", got.Status.ProviderIdentity)
	}
	if got.Status.ObservedDirection != trawlv1alpha1.MirrorDirectionBoth {
		t.Errorf("observed direction = %q, want Both", got.Status.ObservedDirection)
	}
	if len(got.Status.ObservedSources) != 1 || got.Status.ObservedSources[0] != mirror.Spec.Sources[0] {
		t.Errorf("observed sources = %v", got.Status.ObservedSources)
	}
	if got.Status.ObservedTarget != mirror.Spec.Target {
		t.Errorf("observed target = %q", got.Status.ObservedTarget)
	}
	if len(got.Status.ProviderResources) != 6 {
		t.Errorf("provider resources = %#v, want filter + four rules + session", got.Status.ProviderResources)
	}
}

func TestAWSDeletionHoldsTheFinalizerUntilACompleteReadProvesNoOwnedResources(t *testing.T) {
	mirror := awsMirror("aws-delete", "uid-aws-delete")
	mirror.Finalizers = []string{portMirrorFinalizer}
	deletedAt := metav1.NewTime(time.Date(2026, 9, 21, 18, 0, 0, 0, time.UTC))
	mirror.DeletionTimestamp = &deletedAt
	fixture := newMirrorFixture(t, mirror)
	desired := desiredAWS(mirror)
	provider := &fakeAWSProvider{observation: completeAWSObservation(desired)}
	fixture.reconciler.AWS = provider

	fixture.reconcile(t, mirror.Name)
	if len(provider.mutations) != 1 || provider.mutations[0].Verb != awsfabric.VerbDelete ||
		provider.mutations[0].Kind != awsfabric.KindSession {
		t.Fatalf("first cleanup mutation = %#v, want one session delete", provider.mutations)
	}
	got := fixture.read(t, mirror.Name)
	if len(got.Finalizers) != 1 {
		t.Fatalf("finalizer released from a write response: %v", got.Finalizers)
	}

	provider.observation = awsfabric.Observation{
		Identity: awsfabric.Identity{AccountID: desired.AccountID}, Region: desired.Region,
	}
	fixture.reconcile(t, mirror.Name)
	var after trawlv1alpha1.PortMirror
	err := fixture.client.Get(t.Context(), types.NamespacedName{Namespace: testNamespace, Name: mirror.Name}, &after)
	if err != nil && !apierrors.IsNotFound(err) {
		t.Fatalf("reading finalized PortMirror: %v", err)
	}
	if err == nil && len(after.Finalizers) != 0 {
		t.Fatalf("finalizers = %v, want none after verified absence", after.Finalizers)
	}
}

func TestAWSProviderResourceStatusKeepsDuplicateDriftRepresentable(t *testing.T) {
	observed := awsfabric.Observation{Filters: []awsfabric.Filter{
		{ID: "tmf-one"}, {ID: "tmf-two"}, {ID: "tmf-one"},
	}}

	resources := awsProviderResourceStatus(observed)
	if len(resources) != 2 {
		t.Fatalf("provider resources = %#v, want two distinct observed filters", resources)
	}
	if resources[0].LogicalKey == resources[1].LogicalKey {
		t.Fatalf("duplicate logical keys would be rejected by the status map-list: %#v", resources)
	}
}

func TestAWSProviderResourceStatusRemainsWithinTheCRDBound(t *testing.T) {
	observed := awsfabric.Observation{}
	for i := range maxAWSProviderResourcesInStatus + 1 {
		observed.Filters = append(observed.Filters, awsfabric.Filter{ID: fmt.Sprintf("tmf-%02d", i)})
	}

	resources := awsProviderResourceStatus(observed)
	if len(resources) != maxAWSProviderResourcesInStatus {
		t.Fatalf("provider resources = %d, want CRD bound %d", len(resources), maxAWSProviderResourcesInStatus)
	}
}

func TestAWSPlanningConflictRetainsTheSuccessfulProviderObservation(t *testing.T) {
	mirror := awsMirror("aws-external", "uid-aws-external")
	mirror.Finalizers = []string{portMirrorFinalizer}
	fixture := newMirrorFixture(t, mirror)
	observed := emptyAWSObservation(mirror)
	observed.ExternalSessions = []awsfabric.Session{{
		ID: "tms-external", SourceID: mirror.Spec.Sources[0],
	}}
	provider := &fakeAWSProvider{observation: observed}
	fixture.reconciler.AWS = provider

	fixture.reconcile(t, mirror.Name)

	if len(provider.mutations) != 0 {
		t.Fatalf("provider mutations = %#v, want none for an external conflict", provider.mutations)
	}
	got := fixture.read(t, mirror.Name)
	reachable := condition(t, got, status.TypeProviderReachable)
	if reachable.Status != metav1.ConditionTrue || reachable.Reason != status.ReasonAWSProviderReachable {
		t.Errorf("provider condition = %#v, want a successful read", reachable)
	}
	configured := condition(t, got, status.TypeMirrorConfigured)
	if configured.Status != metav1.ConditionFalse || configured.Reason != status.ReasonExternalSourceConflict {
		t.Errorf("mirror condition = %#v, want external conflict", configured)
	}
}

type fakeAWSProvider struct {
	observation awsfabric.Observation
	mutations   []awsfabric.Mutation
	steps       *[]string
	err         error
}

func (f *fakeAWSProvider) Observe(context.Context, awsfabric.Desired) (awsfabric.Observation, error) {
	return f.observation, f.err
}

func (f *fakeAWSProvider) ObserveOwned(context.Context, awsfabric.Desired) (awsfabric.Observation, error) {
	return f.observation, f.err
}

func (f *fakeAWSProvider) Apply(_ context.Context, mutation awsfabric.Mutation) error {
	f.mutations = append(f.mutations, mutation)
	if f.steps != nil {
		*f.steps = append(*f.steps, "aws:"+string(mutation.Verb)+":"+string(mutation.Kind))
	}
	return f.err
}

func awsMirror(name, uid string) *trawlv1alpha1.PortMirror {
	return &trawlv1alpha1.PortMirror{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace, UID: types.UID(uid)},
		Spec: trawlv1alpha1.PortMirrorSpec{
			Provider: trawlv1alpha1.MirrorProviderAWSVPC,
			AWS:      &trawlv1alpha1.AWSMirrorScope{AccountID: "123456789012", Region: "us-east-2"},
			Sources:  []string{"eni-0123456789abcdef0"}, Target: "tmt-0123456789abcdef0",
			Direction: trawlv1alpha1.MirrorDirectionBoth,
		},
	}
}

func emptyAWSObservation(mirror *trawlv1alpha1.PortMirror) awsfabric.Observation {
	return awsfabric.Observation{
		Identity: awsfabric.Identity{AccountID: mirror.Spec.AWS.AccountID},
		Region:   mirror.Spec.AWS.Region, Sources: map[string]bool{mirror.Spec.Sources[0]: true},
		TargetExists: true,
	}
}

func completeAWSObservation(desired awsfabric.Desired) awsfabric.Observation {
	observed := awsfabric.Observation{
		Identity: awsfabric.Identity{AccountID: desired.AccountID}, Region: desired.Region,
		Sources: map[string]bool{desired.Sources[0]: true}, TargetExists: true,
		Filters: []awsfabric.Filter{{ID: "tmf-owned"}},
	}
	for _, rule := range []struct {
		id, direction, cidr string
		version             int
		number              int32
	}{
		{"tmfr-in-4", "Ingress", "0.0.0.0/0", 4, 100},
		{"tmfr-in-6", "Ingress", "::/0", 6, 101},
		{"tmfr-out-4", "Egress", "0.0.0.0/0", 4, 100},
		{"tmfr-out-6", "Egress", "::/0", 6, 101},
	} {
		observed.Rules = append(observed.Rules, awsfabric.Rule{
			ID: rule.id, FilterID: "tmf-owned", Direction: awsfabric.Direction(rule.direction),
			IPVersion: rule.version, RuleNumber: rule.number,
			SourceCIDR: rule.cidr, TargetCIDR: rule.cidr, Accept: true,
		})
	}
	observed.Sessions = []awsfabric.Session{{
		ID: "tms-owned", SourceID: desired.Sources[0], TargetID: desired.TargetID,
		FilterID: "tmf-owned", Number: 1,
	}}
	return observed
}

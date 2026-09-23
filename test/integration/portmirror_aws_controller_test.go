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

package integration

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	trawlv1alpha1 "trawl.cloud/trawl/api/v1alpha1"
	"trawl.cloud/trawl/internal/controller"
	awsfabric "trawl.cloud/trawl/internal/fabric/aws"
)

type integrationAWSProvider struct {
	observation awsfabric.Observation
	mutations   []awsfabric.Mutation
}

func (p *integrationAWSProvider) Observe(context.Context, awsfabric.Desired) (awsfabric.Observation, error) {
	return p.observation, nil
}

func (p *integrationAWSProvider) ObserveOwned(context.Context, awsfabric.Desired) (awsfabric.Observation, error) {
	return p.observation, nil
}

func (p *integrationAWSProvider) Apply(_ context.Context, mutation awsfabric.Mutation) error {
	p.mutations = append(p.mutations, mutation)
	return nil
}

func TestAnAWSMirrorStaysPendingAfterAWriteAndBecomesActiveAfterReadBack(t *testing.T) {
	ns := NewNamespace(t)
	mirror := &trawlv1alpha1.PortMirror{
		ObjectMeta: metav1.ObjectMeta{Name: "aws-lifecycle", Namespace: ns},
		Spec: trawlv1alpha1.PortMirrorSpec{
			Provider: trawlv1alpha1.MirrorProviderAWSVPC,
			AWS:      &trawlv1alpha1.AWSMirrorScope{AccountID: "123456789012", Region: "us-east-2"},
			Sources:  []string{"eni-0123456789abcdef0"},
			Target:   "tmt-0123456789abcdef0", Direction: trawlv1alpha1.MirrorDirectionBoth,
		},
	}
	if err := Client().Create(t.Context(), mirror); err != nil {
		t.Fatalf("creating AWS PortMirror: %v", err)
	}
	provider := &integrationAWSProvider{observation: awsfabric.Observation{
		Identity: awsfabric.Identity{AccountID: mirror.Spec.AWS.AccountID},
		Region:   mirror.Spec.AWS.Region, Sources: map[string]bool{mirror.Spec.Sources[0]: true},
		TargetExists: true,
	}}
	r := &controller.PortMirrorReconciler{
		Client: Client(), AWS: provider, Audit: &fakeCommitter{}, SystemNamespace: ns,
	}

	reconcileMirror(t, r, mirror) // persist finalizer
	reconcileMirror(t, r, mirror) // one filter mutation
	afterWrite := reloadMirror(t, mirror)
	if afterWrite.Status.Phase == trawlv1alpha1.PortMirrorActive {
		t.Fatal("AWS write response was reported Active")
	}
	if len(provider.mutations) != 1 || provider.mutations[0].Kind != awsfabric.KindFilter {
		t.Fatalf("mutations = %#v, want one filter create", provider.mutations)
	}

	provider.observation = matchingAWSIntegrationObservation(mirror)
	reconcileMirror(t, r, mirror)
	afterRead := reloadMirror(t, mirror)
	if afterRead.Status.Phase != trawlv1alpha1.PortMirrorActive {
		t.Fatalf("phase after complete provider read = %q, want Active", afterRead.Status.Phase)
	}
	if len(provider.mutations) != 1 {
		t.Fatalf("matching read caused another mutation: %#v", provider.mutations)
	}
}

func matchingAWSIntegrationObservation(mirror *trawlv1alpha1.PortMirror) awsfabric.Observation {
	observed := awsfabric.Observation{
		Identity: awsfabric.Identity{AccountID: mirror.Spec.AWS.AccountID}, Region: mirror.Spec.AWS.Region,
		Sources: map[string]bool{mirror.Spec.Sources[0]: true}, TargetExists: true,
		Filters: []awsfabric.Filter{{ID: "tmf-owned"}},
	}
	for _, rule := range []struct {
		direction awsfabric.Direction
		version   int
		cidr      string
		number    int32
	}{
		{awsfabric.DirectionIngress, 4, "0.0.0.0/0", 100},
		{awsfabric.DirectionIngress, 6, "::/0", 101},
		{awsfabric.DirectionEgress, 4, "0.0.0.0/0", 100},
		{awsfabric.DirectionEgress, 6, "::/0", 101},
	} {
		observed.Rules = append(observed.Rules, awsfabric.Rule{
			ID:       "tmfr-owned-" + string(rule.direction) + rule.cidr,
			FilterID: "tmf-owned", Direction: rule.direction, IPVersion: rule.version,
			RuleNumber: rule.number, SourceCIDR: rule.cidr, TargetCIDR: rule.cidr, Accept: true,
		})
	}
	observed.Sessions = []awsfabric.Session{{
		ID: "tms-owned", SourceID: mirror.Spec.Sources[0], TargetID: mirror.Spec.Target,
		FilterID: "tmf-owned", Number: 1,
	}}
	return observed
}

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
	"context"
	"errors"
	"testing"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
)

func TestObservationRefusesAMisboundWorkloadIdentityBeforeEC2(t *testing.T) {
	identity := &fakeSTS{account: "999999999999"}
	ec2Client := &fakeEC2{}
	provider := NewProvider(ec2Client, identity, "us-east-2")

	_, err := provider.Observe(t.Context(), referenceDesired())
	if !errors.Is(err, ErrAccountMismatch) {
		t.Fatalf("Observe error = %v, want account mismatch", err)
	}
	if ec2Client.calls != 0 {
		t.Errorf("EC2 calls = %d, want zero before identity matches", ec2Client.calls)
	}
}

type fakeSTS struct {
	account string
	calls   int
}

func (f *fakeSTS) GetCallerIdentity(
	_ context.Context,
	_ *sts.GetCallerIdentityInput,
	_ ...func(*sts.Options),
) (*sts.GetCallerIdentityOutput, error) {
	f.calls++
	return &sts.GetCallerIdentityOutput{Account: sdkaws.String(f.account)}, nil
}

type fakeEC2 struct {
	calls             int
	networkInterfaces []string
	targets           []string
	filters           []ec2types.TrafficMirrorFilter
	rules             []ec2types.TrafficMirrorFilterRule
	sessions          []ec2types.TrafficMirrorSession
	createdFilter     *ec2.CreateTrafficMirrorFilterInput
	createdRule       *ec2.CreateTrafficMirrorFilterRuleInput
	createdSession    *ec2.CreateTrafficMirrorSessionInput
	deletedKind       Kind
	deletedID         string
	writeErr          error
}

func (f *fakeEC2) DescribeNetworkInterfaces(
	_ context.Context,
	_ *ec2.DescribeNetworkInterfacesInput,
	_ ...func(*ec2.Options),
) (*ec2.DescribeNetworkInterfacesOutput, error) {
	f.calls++
	out := &ec2.DescribeNetworkInterfacesOutput{}
	for _, id := range f.networkInterfaces {
		out.NetworkInterfaces = append(out.NetworkInterfaces, ec2types.NetworkInterface{
			NetworkInterfaceId: sdkaws.String(id),
		})
	}
	return out, nil
}

func TestObservationTreatsAMissingExactSourceAsAnErrorNotAnEmptyGraph(t *testing.T) {
	desired := referenceDesired()
	provider := NewProvider(&fakeEC2{}, &fakeSTS{account: desired.AccountID}, desired.Region)

	_, err := provider.Observe(t.Context(), desired)
	if !errors.Is(err, ErrSourceMissing) {
		t.Fatalf("Observe error = %v, want source missing", err)
	}
}

func (f *fakeEC2) DescribeTrafficMirrorTargets(
	_ context.Context,
	_ *ec2.DescribeTrafficMirrorTargetsInput,
	_ ...func(*ec2.Options),
) (*ec2.DescribeTrafficMirrorTargetsOutput, error) {
	f.calls++
	out := &ec2.DescribeTrafficMirrorTargetsOutput{}
	for _, id := range f.targets {
		out.TrafficMirrorTargets = append(out.TrafficMirrorTargets, ec2types.TrafficMirrorTarget{
			TrafficMirrorTargetId: sdkaws.String(id),
		})
	}
	return out, nil
}

func TestObservationTreatsAMissingExactTargetAsAnErrorNotAnEmptyGraph(t *testing.T) {
	desired := referenceDesired()
	provider := NewProvider(&fakeEC2{networkInterfaces: desired.Sources}, &fakeSTS{account: desired.AccountID}, desired.Region)

	_, err := provider.Observe(t.Context(), desired)
	if !errors.Is(err, ErrTargetMissing) {
		t.Fatalf("Observe error = %v, want target missing", err)
	}
}

func (f *fakeEC2) DescribeTrafficMirrorFilters(
	_ context.Context,
	_ *ec2.DescribeTrafficMirrorFiltersInput,
	_ ...func(*ec2.Options),
) (*ec2.DescribeTrafficMirrorFiltersOutput, error) {
	f.calls++
	return &ec2.DescribeTrafficMirrorFiltersOutput{TrafficMirrorFilters: f.filters}, nil
}

func (f *fakeEC2) DescribeTrafficMirrorFilterRules(
	_ context.Context,
	_ *ec2.DescribeTrafficMirrorFilterRulesInput,
	_ ...func(*ec2.Options),
) (*ec2.DescribeTrafficMirrorFilterRulesOutput, error) {
	f.calls++
	return &ec2.DescribeTrafficMirrorFilterRulesOutput{TrafficMirrorFilterRules: f.rules}, nil
}

func (f *fakeEC2) DescribeTrafficMirrorSessions(
	_ context.Context,
	_ *ec2.DescribeTrafficMirrorSessionsInput,
	_ ...func(*ec2.Options),
) (*ec2.DescribeTrafficMirrorSessionsOutput, error) {
	f.calls++
	return &ec2.DescribeTrafficMirrorSessionsOutput{TrafficMirrorSessions: f.sessions}, nil
}

func TestObservationSeparatesUIDOwnedResourcesFromExternalSourceSessions(t *testing.T) {
	desired := referenceDesired()
	ownedTags := []ec2types.Tag{
		{Key: sdkaws.String(TagManagedBy), Value: sdkaws.String(ManagedByValue)},
		{Key: sdkaws.String(TagUID), Value: sdkaws.String(desired.UID)},
	}
	ec2Client := &fakeEC2{
		networkInterfaces: desired.Sources,
		targets:           []string{desired.TargetID},
		filters: []ec2types.TrafficMirrorFilter{{
			TrafficMirrorFilterId: sdkaws.String("tmf-owned"), Tags: ownedTags,
		}},
		rules: []ec2types.TrafficMirrorFilterRule{{
			TrafficMirrorFilterRuleId: sdkaws.String("tmfr-owned"),
			TrafficMirrorFilterId:     sdkaws.String("tmf-owned"),
			TrafficDirection:          ec2types.TrafficDirectionIngress,
			RuleAction:                ec2types.TrafficMirrorRuleActionAccept,
			RuleNumber:                sdkaws.Int32(100), SourceCidrBlock: sdkaws.String(allIPv4CIDR),
			DestinationCidrBlock: sdkaws.String(allIPv4CIDR), Tags: ownedTags,
		}},
		sessions: []ec2types.TrafficMirrorSession{
			{
				TrafficMirrorSessionId: sdkaws.String("tms-owned"),
				NetworkInterfaceId:     desiredString(desired.Sources[0]),
				TrafficMirrorTargetId:  sdkaws.String(desired.TargetID),
				TrafficMirrorFilterId:  sdkaws.String("tmf-owned"),
				SessionNumber:          sdkaws.Int32(1), Tags: ownedTags,
			},
			{
				TrafficMirrorSessionId: sdkaws.String("tms-external"),
				NetworkInterfaceId:     desiredString(desired.Sources[0]),
				TrafficMirrorTargetId:  sdkaws.String("tmt-external"),
				TrafficMirrorFilterId:  sdkaws.String("tmf-external"),
				SessionNumber:          sdkaws.Int32(2),
			},
		},
	}
	provider := NewProvider(ec2Client, &fakeSTS{account: desired.AccountID}, desired.Region)

	observed, err := provider.Observe(t.Context(), desired)
	if err != nil {
		t.Fatalf("Observe: %v", err)
	}
	if len(observed.Filters) != 1 || observed.Filters[0].ID != "tmf-owned" {
		t.Errorf("owned filters = %#v", observed.Filters)
	}
	if len(observed.Rules) != 1 || observed.Rules[0].ID != "tmfr-owned" {
		t.Errorf("owned rules = %#v", observed.Rules)
	}
	if len(observed.Sessions) != 1 || observed.Sessions[0].ID != "tms-owned" {
		t.Errorf("owned sessions = %#v", observed.Sessions)
	}
	if len(observed.ExternalSessions) != 1 || observed.ExternalSessions[0].ID != "tms-external" {
		t.Errorf("external sessions = %#v", observed.ExternalSessions)
	}
}

func desiredString(value string) *string { return &value }

func (f *fakeEC2) CreateTrafficMirrorFilter(
	_ context.Context,
	in *ec2.CreateTrafficMirrorFilterInput,
	_ ...func(*ec2.Options),
) (*ec2.CreateTrafficMirrorFilterOutput, error) {
	f.calls++
	f.createdFilter = in
	return &ec2.CreateTrafficMirrorFilterOutput{}, f.writeErr
}

func TestApplyingAFilterMutationMakesExactlyOneTaggedIdempotentCall(t *testing.T) {
	desired := referenceDesired()
	mutation, _, err := NextMutation(desired, Observation{}, false)
	if err != nil {
		t.Fatalf("planning filter: %v", err)
	}
	ec2Client := &fakeEC2{}
	provider := NewProvider(ec2Client, &fakeSTS{account: desired.AccountID}, desired.Region)

	if err := provider.Apply(t.Context(), mutation); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if ec2Client.calls != 1 {
		t.Fatalf("EC2 calls = %d, want 1", ec2Client.calls)
	}
	if got := sdkaws.ToString(ec2Client.createdFilter.ClientToken); got != mutation.ClientToken {
		t.Errorf("client token = %q, want %q", got, mutation.ClientToken)
	}
	if len(ec2Client.createdFilter.TagSpecifications) != 1 {
		t.Fatalf("tag specifications = %#v", ec2Client.createdFilter.TagSpecifications)
	}
	tags := tagMap(ec2Client.createdFilter.TagSpecifications[0].Tags)
	if tags[TagUID] != desired.UID || tags[TagManagedBy] != ManagedByValue {
		t.Errorf("create tags = %#v", tags)
	}
}

func (f *fakeEC2) CreateTrafficMirrorFilterRule(
	_ context.Context,
	in *ec2.CreateTrafficMirrorFilterRuleInput,
	_ ...func(*ec2.Options),
) (*ec2.CreateTrafficMirrorFilterRuleOutput, error) {
	f.calls++
	f.createdRule = in
	return &ec2.CreateTrafficMirrorFilterRuleOutput{}, nil
}

func TestApplyingARuleMutationDoesNotNarrowProtocolPortsOrCIDRs(t *testing.T) {
	desired := referenceDesired()
	mutation, _, err := NextMutation(desired, Observation{
		Filters: []Filter{{ID: "tmf-owned", Tags: desired.ownershipTags()}},
	}, false)
	if err != nil {
		t.Fatalf("planning rule: %v", err)
	}
	ec2Client := &fakeEC2{}
	provider := NewProvider(ec2Client, &fakeSTS{account: desired.AccountID}, desired.Region)

	if err := provider.Apply(t.Context(), mutation); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	in := ec2Client.createdRule
	if in == nil {
		t.Fatal("CreateTrafficMirrorFilterRule was not called")
	}
	if in.Protocol != nil || in.SourcePortRange != nil || in.DestinationPortRange != nil {
		t.Errorf("rule narrowed traffic: protocol=%v sourcePorts=%v destinationPorts=%v",
			in.Protocol, in.SourcePortRange, in.DestinationPortRange)
	}
	if sdkaws.ToString(in.SourceCidrBlock) != allIPv4CIDR ||
		sdkaws.ToString(in.DestinationCidrBlock) != allIPv4CIDR ||
		in.RuleAction != ec2types.TrafficMirrorRuleActionAccept {
		t.Errorf("rule is not full-packet accept-all: %#v", in)
	}
}

func (f *fakeEC2) CreateTrafficMirrorSession(
	_ context.Context,
	in *ec2.CreateTrafficMirrorSessionInput,
	_ ...func(*ec2.Options),
) (*ec2.CreateTrafficMirrorSessionOutput, error) {
	f.calls++
	f.createdSession = in
	return &ec2.CreateTrafficMirrorSessionOutput{}, nil
}

func TestApplyingASessionMutationRequestsTheWholePacketAtPriorityOne(t *testing.T) {
	desired := referenceDesired()
	observed := matchingFilterAndRules(desired)
	mutation, _, err := NextMutation(desired, observed, false)
	if err != nil {
		t.Fatalf("planning session: %v", err)
	}
	ec2Client := &fakeEC2{}
	provider := NewProvider(ec2Client, &fakeSTS{account: desired.AccountID}, desired.Region)

	if err := provider.Apply(t.Context(), mutation); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	in := ec2Client.createdSession
	if in == nil {
		t.Fatal("CreateTrafficMirrorSession was not called")
	}
	if in.PacketLength != nil {
		t.Errorf("packet length = %d, want omitted for whole packet", sdkaws.ToInt32(in.PacketLength))
	}
	if sdkaws.ToInt32(in.SessionNumber) != 1 {
		t.Errorf("session number = %d, want 1", sdkaws.ToInt32(in.SessionNumber))
	}
	if sdkaws.ToString(in.NetworkInterfaceId) != desired.Sources[0] ||
		sdkaws.ToString(in.TrafficMirrorTargetId) != desired.TargetID {
		t.Errorf("session endpoints = source %q target %q", sdkaws.ToString(in.NetworkInterfaceId), sdkaws.ToString(in.TrafficMirrorTargetId))
	}
}

func (f *fakeEC2) DeleteTrafficMirrorFilter(
	_ context.Context,
	in *ec2.DeleteTrafficMirrorFilterInput,
	_ ...func(*ec2.Options),
) (*ec2.DeleteTrafficMirrorFilterOutput, error) {
	f.calls++
	f.deletedKind, f.deletedID = KindFilter, sdkaws.ToString(in.TrafficMirrorFilterId)
	return &ec2.DeleteTrafficMirrorFilterOutput{}, nil
}

func (f *fakeEC2) DeleteTrafficMirrorFilterRule(
	_ context.Context,
	in *ec2.DeleteTrafficMirrorFilterRuleInput,
	_ ...func(*ec2.Options),
) (*ec2.DeleteTrafficMirrorFilterRuleOutput, error) {
	f.calls++
	f.deletedKind, f.deletedID = KindRule, sdkaws.ToString(in.TrafficMirrorFilterRuleId)
	return &ec2.DeleteTrafficMirrorFilterRuleOutput{}, nil
}

func (f *fakeEC2) DeleteTrafficMirrorSession(
	_ context.Context,
	in *ec2.DeleteTrafficMirrorSessionInput,
	_ ...func(*ec2.Options),
) (*ec2.DeleteTrafficMirrorSessionOutput, error) {
	f.calls++
	f.deletedKind, f.deletedID = KindSession, sdkaws.ToString(in.TrafficMirrorSessionId)
	return &ec2.DeleteTrafficMirrorSessionOutput{}, nil
}

func TestEachDeleteMutationMakesOneCallForItsExactObservedID(t *testing.T) {
	tests := []struct {
		kind Kind
		id   string
	}{
		{KindSession, "tms-0123"},
		{KindRule, "tmfr-0123"},
		{KindFilter, "tmf-0123"},
	}
	for _, tt := range tests {
		t.Run(string(tt.kind), func(t *testing.T) {
			ec2Client := &fakeEC2{}
			provider := NewProvider(ec2Client, &fakeSTS{}, "us-east-2")
			mutation := Mutation{Verb: VerbDelete, Kind: tt.kind, ProviderID: tt.id}

			if err := provider.Apply(t.Context(), mutation); err != nil {
				t.Fatalf("Apply: %v", err)
			}
			if ec2Client.calls != 1 || ec2Client.deletedKind != tt.kind || ec2Client.deletedID != tt.id {
				t.Errorf("delete call = count %d kind %s id %q", ec2Client.calls, ec2Client.deletedKind, ec2Client.deletedID)
			}
		})
	}
}

func TestCleanupObservationDoesNotRequireDeletedSourcesOrTarget(t *testing.T) {
	desired := referenceDesired()
	ownedTags := []ec2types.Tag{
		{Key: sdkaws.String(TagManagedBy), Value: sdkaws.String(ManagedByValue)},
		{Key: sdkaws.String(TagUID), Value: sdkaws.String(desired.UID)},
	}
	ec2Client := &fakeEC2{filters: []ec2types.TrafficMirrorFilter{{
		TrafficMirrorFilterId: sdkaws.String("tmf-owned"), Tags: ownedTags,
	}}}
	provider := NewProvider(ec2Client, &fakeSTS{account: desired.AccountID}, desired.Region)

	observed, err := provider.ObserveOwned(t.Context(), desired)
	if err != nil {
		t.Fatalf("ObserveOwned: %v", err)
	}
	if len(observed.Filters) != 1 || observed.Filters[0].ID != "tmf-owned" {
		t.Fatalf("owned filters = %#v", observed.Filters)
	}
}

func TestProviderClassifiesAuthorizationAndThrottleErrorsWithoutUsingMessageTextAsAReason(t *testing.T) {
	tests := []struct {
		code string
		want error
	}{
		{"UnauthorizedOperation", ErrAuthorizationFailed},
		{"RequestLimitExceeded", ErrThrottled},
	}
	for _, tt := range tests {
		t.Run(tt.code, func(t *testing.T) {
			desired := referenceDesired()
			mutation, _, err := NextMutation(desired, Observation{}, false)
			if err != nil {
				t.Fatalf("planning filter: %v", err)
			}
			ec2Client := &fakeEC2{writeErr: &smithy.GenericAPIError{
				Code: tt.code, Message: "unbounded provider detail",
			}}
			provider := NewProvider(ec2Client, &fakeSTS{}, desired.Region)

			err = provider.Apply(t.Context(), mutation)
			if !errors.Is(err, tt.want) {
				t.Fatalf("Apply error = %v, want category %v", err, tt.want)
			}
		})
	}
}

type pagedEC2 struct {
	fakeEC2
	filterCalls int
	tags        []ec2types.Tag
}

func (f *pagedEC2) DescribeTrafficMirrorFilters(
	_ context.Context,
	in *ec2.DescribeTrafficMirrorFiltersInput,
	_ ...func(*ec2.Options),
) (*ec2.DescribeTrafficMirrorFiltersOutput, error) {
	f.calls++
	f.filterCalls++
	if sdkaws.ToString(in.NextToken) == "" {
		return &ec2.DescribeTrafficMirrorFiltersOutput{
			TrafficMirrorFilters: []ec2types.TrafficMirrorFilter{{
				TrafficMirrorFilterId: sdkaws.String("tmf-page-1"), Tags: f.tags,
			}},
			NextToken: sdkaws.String("page-2"),
		}, nil
	}
	return &ec2.DescribeTrafficMirrorFiltersOutput{TrafficMirrorFilters: []ec2types.TrafficMirrorFilter{{
		TrafficMirrorFilterId: sdkaws.String("tmf-page-2"), Tags: f.tags,
	}}}, nil
}

func TestObservationConsumesEveryPageBeforeItCanClaimAbsenceOrUniqueness(t *testing.T) {
	desired := referenceDesired()
	tags := []ec2types.Tag{
		{Key: sdkaws.String(TagManagedBy), Value: sdkaws.String(ManagedByValue)},
		{Key: sdkaws.String(TagUID), Value: sdkaws.String(desired.UID)},
	}
	ec2Client := &pagedEC2{
		fakeEC2: fakeEC2{networkInterfaces: desired.Sources, targets: []string{desired.TargetID}},
		tags:    tags,
	}
	provider := NewProvider(ec2Client, &fakeSTS{account: desired.AccountID}, desired.Region)

	observed, err := provider.Observe(t.Context(), desired)
	if err != nil {
		t.Fatalf("Observe: %v", err)
	}
	if ec2Client.filterCalls != 2 || len(observed.Filters) != 2 {
		t.Fatalf("filter pages = %d, observed filters = %#v", ec2Client.filterCalls, observed.Filters)
	}
	if _, _, err := NextMutation(desired, observed, false); !errors.Is(err, ErrAmbiguousOwnedGraph) {
		t.Fatalf("planning paginated duplicate filters: %v, want ambiguity", err)
	}
}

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
	"fmt"
	"slices"
	"strings"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
)

var (
	ErrAccountMismatch      = errors.New("AWS workload identity account does not match PortMirror scope")
	ErrSourceMissing        = errors.New("AWS source network interface does not exist")
	ErrTargetMissing        = errors.New("AWS Traffic Mirror target does not exist")
	ErrAuthorizationFailed  = errors.New("AWS authorization failed")
	ErrThrottled            = errors.New("AWS request was throttled")
	ErrEventuallyConsistent = errors.New("AWS state is not yet consistent")
	ErrProviderRefused      = errors.New("AWS refused the Traffic Mirroring request")
)

type Provider struct {
	ec2    EC2API
	sts    STSAPI
	region string
}

func NewProvider(ec2Client EC2API, stsClient STSAPI, region string) *Provider {
	return &Provider{ec2: ec2Client, sts: stsClient, region: region}
}

func (p *Provider) Observe(ctx context.Context, desired Desired) (Observation, error) {
	accountID, err := p.verifyIdentity(ctx, desired.AccountID)
	if err != nil {
		return Observation{}, err
	}

	found := make(map[string]bool, len(desired.Sources))
	var token *string
	for {
		page, describeErr := p.ec2.DescribeNetworkInterfaces(ctx, &ec2.DescribeNetworkInterfacesInput{
			NetworkInterfaceIds: desired.Sources,
			NextToken:           token,
		})
		if describeErr != nil {
			if awsErrorCode(describeErr) == "InvalidNetworkInterfaceID.NotFound" {
				return Observation{}, fmt.Errorf("%w: one or more requested ENIs", ErrSourceMissing)
			}
			return Observation{}, classifyAWS("describing AWS source network interfaces", describeErr)
		}
		for _, networkInterface := range page.NetworkInterfaces {
			found[sdkaws.ToString(networkInterface.NetworkInterfaceId)] = true
		}
		if page.NextToken == nil || sdkaws.ToString(page.NextToken) == "" {
			break
		}
		token = page.NextToken
	}
	for _, sourceID := range desired.Sources {
		if !found[sourceID] {
			return Observation{}, fmt.Errorf("%w: %s", ErrSourceMissing, sourceID)
		}
	}
	targetFound := false
	token = nil
	for {
		page, describeErr := p.ec2.DescribeTrafficMirrorTargets(ctx, &ec2.DescribeTrafficMirrorTargetsInput{
			TrafficMirrorTargetIds: []string{desired.TargetID},
			NextToken:              token,
		})
		if describeErr != nil {
			if awsErrorCode(describeErr) == "InvalidTrafficMirrorTargetId.NotFound" {
				return Observation{}, fmt.Errorf("%w: %s", ErrTargetMissing, desired.TargetID)
			}
			return Observation{}, classifyAWS("describing AWS Traffic Mirror target", describeErr)
		}
		for _, target := range page.TrafficMirrorTargets {
			if sdkaws.ToString(target.TrafficMirrorTargetId) == desired.TargetID {
				targetFound = true
			}
		}
		if page.NextToken == nil || sdkaws.ToString(page.NextToken) == "" {
			break
		}
		token = page.NextToken
	}
	if !targetFound {
		return Observation{}, fmt.Errorf("%w: %s", ErrTargetMissing, desired.TargetID)
	}
	observed := Observation{
		Identity: Identity{AccountID: accountID}, Region: p.region, Sources: found, TargetExists: true,
		ObservedAt: time.Now().UTC(),
	}
	if err := p.observeMirrorResources(ctx, desired, &observed); err != nil {
		return Observation{}, err
	}
	return observed, nil
}

// ObserveOwned reads only identity and UID-owned resources. Cleanup must keep
// working after a source ENI or pre-existing target has been deleted outside
// Trawl; requiring those dependencies here would strand billable resources.
func (p *Provider) ObserveOwned(ctx context.Context, desired Desired) (Observation, error) {
	accountID, err := p.verifyIdentity(ctx, desired.AccountID)
	if err != nil {
		return Observation{}, err
	}
	observed := Observation{
		Identity: Identity{AccountID: accountID}, Region: p.region, ObservedAt: time.Now().UTC(),
	}
	if err := p.observeMirrorResources(ctx, desired, &observed); err != nil {
		return Observation{}, err
	}
	return observed, nil
}

func (p *Provider) verifyIdentity(ctx context.Context, expectedAccount string) (string, error) {
	identity, err := p.sts.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", classifyAWS("getting AWS caller identity", err)
	}
	accountID := sdkaws.ToString(identity.Account)
	if accountID != expectedAccount {
		return "", fmt.Errorf("%w: got %q, expected %q", ErrAccountMismatch, accountID, expectedAccount)
	}
	return accountID, nil
}

func (p *Provider) observeMirrorResources(ctx context.Context, desired Desired, observed *Observation) error {
	var token *string
	for {
		page, err := p.ec2.DescribeTrafficMirrorFilters(ctx, &ec2.DescribeTrafficMirrorFiltersInput{NextToken: token})
		if err != nil {
			return classifyAWS("describing AWS Traffic Mirror filters", err)
		}
		for _, filter := range page.TrafficMirrorFilters {
			tags := tagMap(filter.Tags)
			if ownedBy(tags, desired.UID) {
				observed.Filters = append(observed.Filters, Filter{ID: sdkaws.ToString(filter.TrafficMirrorFilterId), Tags: tags})
			}
		}
		if sdkaws.ToString(page.NextToken) == "" {
			break
		}
		token = page.NextToken
	}

	token = nil
	for {
		page, err := p.ec2.DescribeTrafficMirrorFilterRules(ctx, &ec2.DescribeTrafficMirrorFilterRulesInput{NextToken: token})
		if err != nil {
			return classifyAWS("describing AWS Traffic Mirror filter rules", err)
		}
		for _, rule := range page.TrafficMirrorFilterRules {
			tags := tagMap(rule.Tags)
			if !ownedBy(tags, desired.UID) {
				continue
			}
			direction := DirectionIngress
			if rule.TrafficDirection == ec2types.TrafficDirectionEgress {
				direction = DirectionEgress
			}
			ipVersion := 4
			if strings.Contains(sdkaws.ToString(rule.SourceCidrBlock), ":") {
				ipVersion = 6
			}
			observed.Rules = append(observed.Rules, Rule{
				ID:       sdkaws.ToString(rule.TrafficMirrorFilterRuleId),
				FilterID: sdkaws.ToString(rule.TrafficMirrorFilterId), Direction: direction,
				IPVersion: ipVersion, RuleNumber: sdkaws.ToInt32(rule.RuleNumber),
				SourceCIDR: sdkaws.ToString(rule.SourceCidrBlock),
				TargetCIDR: sdkaws.ToString(rule.DestinationCidrBlock),
				Accept:     rule.RuleAction == ec2types.TrafficMirrorRuleActionAccept,
				Protocol:   rule.Protocol, SourcePorts: rule.SourcePortRange != nil,
				TargetPorts: rule.DestinationPortRange != nil, Tags: tags,
			})
		}
		if sdkaws.ToString(page.NextToken) == "" {
			break
		}
		token = page.NextToken
	}

	token = nil
	for {
		page, err := p.ec2.DescribeTrafficMirrorSessions(ctx, &ec2.DescribeTrafficMirrorSessionsInput{NextToken: token})
		if err != nil {
			return classifyAWS("describing AWS Traffic Mirror sessions", err)
		}
		for _, session := range page.TrafficMirrorSessions {
			tags := tagMap(session.Tags)
			item := Session{
				ID:       sdkaws.ToString(session.TrafficMirrorSessionId),
				SourceID: sdkaws.ToString(session.NetworkInterfaceId),
				TargetID: sdkaws.ToString(session.TrafficMirrorTargetId),
				FilterID: sdkaws.ToString(session.TrafficMirrorFilterId),
				Number:   sdkaws.ToInt32(session.SessionNumber), PacketLen: session.PacketLength, Tags: tags,
			}
			if ownedBy(tags, desired.UID) {
				observed.Sessions = append(observed.Sessions, item)
			} else if slices.Contains(desired.Sources, item.SourceID) {
				observed.ExternalSessions = append(observed.ExternalSessions, item)
			}
		}
		if sdkaws.ToString(page.NextToken) == "" {
			break
		}
		token = page.NextToken
	}
	return nil
}

func tagMap(tags []ec2types.Tag) map[string]string {
	out := make(map[string]string, len(tags))
	for _, tag := range tags {
		out[sdkaws.ToString(tag.Key)] = sdkaws.ToString(tag.Value)
	}
	return out
}

func ownedBy(tags map[string]string, uid string) bool {
	return tags[TagManagedBy] == ManagedByValue && tags[TagUID] == uid
}

// Apply translates one pure planner mutation into exactly one EC2 write. It
// never reads or chains dependent calls; reconciliation must observe again
// before planning the next mutation.
func (p *Provider) Apply(ctx context.Context, mutation Mutation) error {
	if mutation.Verb == VerbCreate && mutation.Kind == KindFilter {
		_, err := p.ec2.CreateTrafficMirrorFilter(ctx, &ec2.CreateTrafficMirrorFilterInput{
			ClientToken: sdkaws.String(mutation.ClientToken),
			Description: sdkaws.String("Trawl-owned Traffic Mirror filter (" + mutation.LogicalKey + ")"),
			TagSpecifications: []ec2types.TagSpecification{{
				ResourceType: ec2types.ResourceTypeTrafficMirrorFilter,
				Tags:         sdkTags(mutation.Tags),
			}},
		})
		if err != nil {
			return classifyAWS("creating AWS Traffic Mirror filter", err)
		}
		return nil
	}
	if mutation.Verb == VerbCreate && mutation.Kind == KindRule {
		direction := ec2types.TrafficDirectionIngress
		if mutation.Direction == DirectionEgress {
			direction = ec2types.TrafficDirectionEgress
		}
		_, err := p.ec2.CreateTrafficMirrorFilterRule(ctx, &ec2.CreateTrafficMirrorFilterRuleInput{
			ClientToken:           sdkaws.String(mutation.ClientToken),
			Description:           sdkaws.String("Trawl-owned full-packet rule (" + mutation.LogicalKey + ")"),
			TrafficMirrorFilterId: sdkaws.String(mutation.FilterID),
			TrafficDirection:      direction,
			RuleAction:            ec2types.TrafficMirrorRuleActionAccept,
			RuleNumber:            sdkaws.Int32(mutation.RuleNumber),
			SourceCidrBlock:       sdkaws.String(mutation.SourceCIDR),
			DestinationCidrBlock:  sdkaws.String(mutation.TargetCIDR),
			TagSpecifications: []ec2types.TagSpecification{{
				ResourceType: ec2types.ResourceTypeTrafficMirrorFilterRule,
				Tags:         sdkTags(mutation.Tags),
			}},
		})
		if err != nil {
			return classifyAWS("creating AWS Traffic Mirror filter rule", err)
		}
		return nil
	}
	if mutation.Verb == VerbCreate && mutation.Kind == KindSession {
		_, err := p.ec2.CreateTrafficMirrorSession(ctx, &ec2.CreateTrafficMirrorSessionInput{
			ClientToken:           sdkaws.String(mutation.ClientToken),
			Description:           sdkaws.String("Trawl-owned Traffic Mirror session (" + mutation.LogicalKey + ")"),
			NetworkInterfaceId:    sdkaws.String(mutation.SourceID),
			TrafficMirrorTargetId: sdkaws.String(mutation.TargetID),
			TrafficMirrorFilterId: sdkaws.String(mutation.FilterID),
			SessionNumber:         sdkaws.Int32(mutation.SessionNumber),
			TagSpecifications: []ec2types.TagSpecification{{
				ResourceType: ec2types.ResourceTypeTrafficMirrorSession,
				Tags:         sdkTags(mutation.Tags),
			}},
		})
		if err != nil {
			return classifyAWS("creating AWS Traffic Mirror session", err)
		}
		return nil
	}
	if mutation.Verb == VerbDelete {
		var err error
		switch mutation.Kind {
		case KindSession:
			_, err = p.ec2.DeleteTrafficMirrorSession(ctx, &ec2.DeleteTrafficMirrorSessionInput{
				TrafficMirrorSessionId: sdkaws.String(mutation.ProviderID),
			})
		case KindRule:
			_, err = p.ec2.DeleteTrafficMirrorFilterRule(ctx, &ec2.DeleteTrafficMirrorFilterRuleInput{
				TrafficMirrorFilterRuleId: sdkaws.String(mutation.ProviderID),
			})
		case KindFilter:
			_, err = p.ec2.DeleteTrafficMirrorFilter(ctx, &ec2.DeleteTrafficMirrorFilterInput{
				TrafficMirrorFilterId: sdkaws.String(mutation.ProviderID),
			})
		default:
			return fmt.Errorf("unsupported AWS delete kind %s", mutation.Kind)
		}
		if err != nil {
			return classifyAWS(fmt.Sprintf("deleting AWS %s %s", mutation.Kind, mutation.ProviderID), err)
		}
		return nil
	}
	return fmt.Errorf("unsupported AWS mutation %s %s", mutation.Verb, mutation.Kind)
}

func classifyAWS(operation string, err error) error {
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		return fmt.Errorf("%s: %w", operation, err)
	}
	var category error
	switch apiErr.ErrorCode() {
	case "UnauthorizedOperation", "AuthFailure", "AccessDenied", "AccessDeniedException":
		category = ErrAuthorizationFailed
	case "RequestLimitExceeded", "Throttling", "ThrottlingException", "TooManyRequestsException":
		category = ErrThrottled
	case "InvalidTrafficMirrorFilterId.NotFound", "InvalidTrafficMirrorFilterRuleId.NotFound",
		"InvalidTrafficMirrorSessionId.NotFound":
		category = ErrEventuallyConsistent
	default:
		category = ErrProviderRefused
	}
	return fmt.Errorf("%s: %w: %w", operation, category, err)
}

func awsErrorCode(err error) string {
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		return apiErr.ErrorCode()
	}
	return ""
}

func sdkTags(tags map[string]string) []ec2types.Tag {
	keys := make([]string, 0, len(tags))
	for key := range tags {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	out := make([]ec2types.Tag, 0, len(keys))
	for _, key := range keys {
		out = append(out, ec2types.Tag{Key: sdkaws.String(key), Value: sdkaws.String(tags[key])})
	}
	return out
}

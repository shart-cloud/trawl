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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
)

var (
	ErrExternalSourceConflict = errors.New("requested source has a Traffic Mirror session not owned by this PortMirror")
	ErrAmbiguousOwnedGraph    = errors.New("multiple UID-owned resources have the same logical identity")
)

// NextMutation returns at most one provider mutation. complete is true only
// when the supplied observation already proves the requested terminal state.
func NextMutation(desired Desired, observed Observation, deleting bool) (mutation Mutation, complete bool, err error) {
	if deleting {
		if session, ok := firstSession(observed.Sessions); ok {
			return deleteMutation(desired, KindSession, "session/"+session.SourceID, session.ID), false, nil
		}
		if rule, ok := firstRule(observed.Rules); ok {
			return deleteMutation(desired, KindRule, logicalRuleKey(rule), rule.ID), false, nil
		}
		if filter, ok := firstFilter(observed.Filters); ok {
			return deleteMutation(desired, KindFilter, "filter", filter.ID), false, nil
		}
		return Mutation{}, true, nil
	}
	// A valid declaration can own at most 48 sessions, four direction/family
	// rules, and one filter. Anything larger cannot be a partially converged
	// desired graph and would overflow the bounded status/audit representation.
	if len(observed.Filters)+len(observed.Rules)+len(observed.Sessions) > 64 {
		return Mutation{}, false, fmt.Errorf("%w: more than 64 UID-owned resources", ErrAmbiguousOwnedGraph)
	}
	for _, external := range observed.ExternalSessions {
		if slices.Contains(desired.Sources, external.SourceID) {
			return Mutation{}, false, ErrExternalSourceConflict
		}
	}
	if len(observed.Filters) == 0 {
		if session, ok := firstSession(observed.Sessions); ok {
			return deleteMutation(desired, KindSession, "session/"+session.SourceID, session.ID), false, nil
		}
		if rule, ok := firstRule(observed.Rules); ok {
			return deleteMutation(desired, KindRule, logicalRuleKey(rule), rule.ID), false, nil
		}
		return createMutation(desired, KindFilter, "filter"), false, nil
	}
	if len(observed.Filters) > 1 {
		return Mutation{}, false, ErrAmbiguousOwnedGraph
	}
	filterID := observed.Filters[0].ID
	validSessions := make(map[string]int)
	for _, session := range observed.Sessions {
		if slices.Contains(desired.Sources, session.SourceID) &&
			hasSession([]Session{session}, session.SourceID, desired.TargetID, filterID) {
			validSessions[session.SourceID]++
			continue
		}
		return deleteMutation(desired, KindSession, "session/"+session.SourceID, session.ID), false, nil
	}
	for sourceID, count := range validSessions {
		if count > 1 {
			return Mutation{}, false, fmt.Errorf("%w: session/%s", ErrAmbiguousOwnedGraph, sourceID)
		}
	}
	validRules := make(map[string]int)
	for _, rule := range observed.Rules {
		matched := ""
		for _, want := range desiredRules(desired.Direction) {
			if hasRule([]Rule{rule}, filterID, want) {
				matched = want.logicalKey
				break
			}
		}
		if matched == "" {
			return deleteMutation(desired, KindRule, logicalRuleKey(rule), rule.ID), false, nil
		}
		validRules[matched]++
	}
	for logicalKey, count := range validRules {
		if count > 1 {
			return Mutation{}, false, fmt.Errorf("%w: %s", ErrAmbiguousOwnedGraph, logicalKey)
		}
	}
	for _, want := range desiredRules(desired.Direction) {
		if hasRule(observed.Rules, filterID, want) {
			continue
		}
		mutation := createMutation(desired, KindRule, want.logicalKey)
		mutation.FilterID = filterID
		mutation.Direction = want.direction
		mutation.IPVersion = want.ipVersion
		mutation.RuleNumber = want.ruleNumber
		mutation.SourceCIDR = want.cidr
		mutation.TargetCIDR = want.cidr
		return mutation, false, nil
	}
	sources := slices.Clone(desired.Sources)
	slices.Sort(sources)
	for _, sourceID := range sources {
		if hasSession(observed.Sessions, sourceID, desired.TargetID, filterID) {
			continue
		}
		mutation := createMutation(desired, KindSession, "session/"+sourceID)
		mutation.SourceID = sourceID
		mutation.FilterID = filterID
		mutation.TargetID = desired.TargetID
		mutation.SessionNumber = 1
		return mutation, false, nil
	}
	return Mutation{}, true, nil
}

// ObservedDirection returns the complete full-packet rule coverage proved by
// one observed filter. An incomplete, duplicate, or narrowed rule set proves
// no direction and returns the empty value; status must not turn a partial
// graph into a stronger claim than the provider read supports.
func ObservedDirection(observed Observation) Direction {
	if len(observed.Filters) != 1 {
		return ""
	}
	filterID := observed.Filters[0].ID
	matched := make(map[string]bool, len(observed.Rules))
	for _, rule := range observed.Rules {
		logicalKey := ""
		for _, want := range desiredRules(DirectionBoth) {
			if hasRule([]Rule{rule}, filterID, want) {
				logicalKey = want.logicalKey
				break
			}
		}
		if logicalKey == "" || matched[logicalKey] {
			return ""
		}
		matched[logicalKey] = true
	}

	ingress := matched["rule/ingress/ipv4"] && matched["rule/ingress/ipv6"]
	egress := matched["rule/egress/ipv4"] && matched["rule/egress/ipv6"]
	switch {
	case ingress && egress && len(matched) == 4:
		return DirectionBoth
	case ingress && len(matched) == 2:
		return DirectionIngress
	case egress && len(matched) == 2:
		return DirectionEgress
	default:
		return ""
	}
}

type ruleSpec struct {
	logicalKey string
	direction  Direction
	ipVersion  int
	ruleNumber int32
	cidr       string
}

func desiredRules(direction Direction) []ruleSpec {
	var out []ruleSpec
	if direction == DirectionBoth || direction == DirectionIngress || direction == "" {
		out = append(out,
			ruleSpec{"rule/ingress/ipv4", DirectionIngress, 4, 100, allIPv4CIDR},
			ruleSpec{"rule/ingress/ipv6", DirectionIngress, 6, 101, allIPv6CIDR},
		)
	}
	if direction == DirectionBoth || direction == DirectionEgress || direction == "" {
		out = append(out,
			ruleSpec{"rule/egress/ipv4", DirectionEgress, 4, 100, allIPv4CIDR},
			ruleSpec{"rule/egress/ipv6", DirectionEgress, 6, 101, allIPv6CIDR},
		)
	}
	return out
}

func hasRule(rules []Rule, filterID string, want ruleSpec) bool {
	for _, rule := range rules {
		if rule.FilterID == filterID && rule.Direction == want.direction &&
			rule.IPVersion == want.ipVersion && rule.RuleNumber == want.ruleNumber &&
			rule.SourceCIDR == want.cidr && rule.TargetCIDR == want.cidr && rule.Accept &&
			rule.Protocol == nil && !rule.SourcePorts && !rule.TargetPorts {
			return true
		}
	}
	return false
}

func hasSession(sessions []Session, sourceID, targetID, filterID string) bool {
	for _, session := range sessions {
		if session.SourceID == sourceID && session.TargetID == targetID &&
			session.FilterID == filterID && session.Number == 1 && session.PacketLen == nil {
			return true
		}
	}
	return false
}

func createMutation(desired Desired, kind Kind, logicalKey string) Mutation {
	fingerprint := digest(
		string(kind), logicalKey, desired.UID, desired.AccountID, desired.Region,
		desired.TargetID, string(desired.Direction),
	)
	return Mutation{
		Verb: VerbCreate, Kind: kind, LogicalKey: logicalKey,
		Tags: desired.ownershipTags(), ClientToken: "trawl-" + fingerprint[:48],
		DesiredFingerprint: fingerprint,
	}
}

func deleteMutation(desired Desired, kind Kind, logicalKey, providerID string) Mutation {
	return Mutation{
		Verb: VerbDelete, Kind: kind, LogicalKey: logicalKey, ProviderID: providerID,
		DesiredFingerprint: digest(string(kind), logicalKey, providerID, desired.UID, "delete"),
	}
}

func firstSession(items []Session) (Session, bool) {
	if len(items) == 0 {
		return Session{}, false
	}
	first := items[0]
	for _, item := range items[1:] {
		if item.ID < first.ID {
			first = item
		}
	}
	return first, true
}

func firstRule(items []Rule) (Rule, bool) {
	if len(items) == 0 {
		return Rule{}, false
	}
	first := items[0]
	for _, item := range items[1:] {
		if item.ID < first.ID {
			first = item
		}
	}
	return first, true
}

func firstFilter(items []Filter) (Filter, bool) {
	if len(items) == 0 {
		return Filter{}, false
	}
	first := items[0]
	for _, item := range items[1:] {
		if item.ID < first.ID {
			first = item
		}
	}
	return first, true
}

func logicalRuleKey(rule Rule) string {
	direction := "ingress"
	if rule.Direction == DirectionEgress {
		direction = "egress"
	}
	family := "ipv4"
	if rule.IPVersion == 6 {
		family = "ipv6"
	}
	return "rule/" + direction + "/" + family
}

func digest(parts ...string) string {
	h := sha256.New()
	for _, part := range parts {
		_, _ = h.Write([]byte(strconv.Itoa(len(part))))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil))
}

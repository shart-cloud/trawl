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

// Package aws models and realizes AWS VPC Traffic Mirroring without depending
// on Kubernetes. A provider observation is the complete input to the pure
// planner, which makes its next decision reproducible from durable evidence.
package aws

import "time"

const (
	TagManagedBy = "trawl.cloud/managed-by"
	TagUID       = "trawl.cloud/portmirror-uid"
	TagNamespace = "trawl.cloud/portmirror-namespace"
	TagName      = "trawl.cloud/portmirror-name"

	ManagedByValue = "trawl"
	allIPv4CIDR    = "0.0.0.0/0"
	allIPv6CIDR    = "::/0"
)

type Direction string

const (
	DirectionBoth    Direction = "Both"
	DirectionIngress Direction = "Ingress"
	DirectionEgress  Direction = "Egress"
)

type Desired struct {
	UID       string
	Namespace string
	Name      string
	AccountID string
	Region    string
	Sources   []string
	TargetID  string
	Direction Direction
}

type Identity struct {
	AccountID string
}

type Filter struct {
	ID   string
	Tags map[string]string
}

type Rule struct {
	ID          string
	FilterID    string
	Direction   Direction
	IPVersion   int
	RuleNumber  int32
	SourceCIDR  string
	TargetCIDR  string
	Accept      bool
	Protocol    *int32
	SourcePorts bool
	TargetPorts bool
	Tags        map[string]string
}

type Session struct {
	ID        string
	SourceID  string
	TargetID  string
	FilterID  string
	Number    int32
	PacketLen *int32
	Tags      map[string]string
}

type Observation struct {
	Identity         Identity
	Region           string
	Sources          map[string]bool
	TargetExists     bool
	Filters          []Filter
	Rules            []Rule
	Sessions         []Session
	ExternalSessions []Session
	ObservedAt       time.Time
}

type Verb string

const (
	VerbCreate Verb = "Create"
	VerbDelete Verb = "Delete"
)

type Kind string

const (
	KindFilter  Kind = "TrafficMirrorFilter"
	KindRule    Kind = "TrafficMirrorFilterRule"
	KindSession Kind = "TrafficMirrorSession"
)

type Mutation struct {
	Verb               Verb
	Kind               Kind
	LogicalKey         string
	ProviderID         string
	SourceID           string
	FilterID           string
	TargetID           string
	Direction          Direction
	IPVersion          int
	RuleNumber         int32
	SourceCIDR         string
	TargetCIDR         string
	SessionNumber      int32
	Tags               map[string]string
	ClientToken        string
	DesiredFingerprint string
}

func (d Desired) ownershipTags() map[string]string {
	return map[string]string{
		TagManagedBy: ManagedByValue,
		TagUID:       d.UID,
		TagNamespace: d.Namespace,
		TagName:      d.Name,
	}
}

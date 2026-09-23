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

package audit

import (
	"bytes"
	"strings"
	"testing"
)

func TestProviderResourcesAreStructuredSanitizedAndStablyEncoded(t *testing.T) {
	record := Record{
		Action: ActionPortMirrorConfigure, Decision: DecisionAllowed,
		StableKey: "automatic/key",
		ProviderResources: []ProviderResource{{
			Provider: "AWSVPC", AccountID: "123456789012", Region: "us-east-2",
			Kind: "TrafficMirrorSession", LogicalKey: "session/eni-0123",
			ID: "tms-0123 token=deadbeef",
		}},
	}

	sanitized := record.Sanitized()
	if strings.Contains(sanitized.ProviderResources[0].ID, "deadbeef") {
		t.Fatalf("provider resource leaked a signature: %q", sanitized.ProviderResources[0].ID)
	}
	first, err := Encode(sanitized)
	if err != nil {
		t.Fatalf("encoding record: %v", err)
	}
	second, err := Encode(sanitized)
	if err != nil {
		t.Fatalf("re-encoding record: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Errorf("encoding changed across retry:\n%s\n%s", first, second)
	}
	decoded, err := Decode(first)
	if err != nil {
		t.Fatalf("decoding record: %v", err)
	}
	if len(decoded.ProviderResources) != 1 || decoded.ProviderResources[0].LogicalKey != "session/eni-0123" {
		t.Fatalf("provider resources did not round trip: %#v", decoded.ProviderResources)
	}
}

func TestProviderResourceAuditFieldsAreBoundedAndClosed(t *testing.T) {
	record := Record{
		Action: ActionPortMirrorConfigure, Decision: DecisionAllowed, StableKey: "automatic/key",
		ProviderResources: []ProviderResource{{
			Provider: "SomeCloud", Kind: "Anything", LogicalKey: "",
		}},
	}
	if err := record.Validate(); err == nil {
		t.Fatal("audit accepted an unbounded provider, kind, and empty logical key")
	}
}

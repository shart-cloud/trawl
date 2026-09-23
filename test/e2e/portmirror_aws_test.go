//go:build acceptance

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

package e2e

import (
	"context"
	"os"
	"strings"
	"testing"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// TestSelectedAWSAcceptancePrerequisitesFailLoudly is the opt-in boundary for
// the real provider suite. Not selecting AWS is genuinely not applicable to an
// ordinary acceptance run. Once selected, however, a missing identity or exact
// dependency is a failure: silently skipping it would make CI claim cloud
// coverage that nobody checked.
func TestSelectedAWSAcceptancePrerequisitesFailLoudly(t *testing.T) {
	if os.Getenv("TRAWL_E2E_AWS") != "1" {
		t.Skip("set TRAWL_E2E_AWS=1 to select the AWS Traffic Mirroring acceptance suite")
	}
	accountID := requiredAWSAcceptanceEnv(t, "TRAWL_E2E_AWS_ACCOUNT_ID")
	region := requiredAWSAcceptanceEnv(t, "TRAWL_E2E_AWS_REGION")
	targetID := requiredAWSAcceptanceEnv(t, "TRAWL_E2E_AWS_TARGET_ID")
	sources := strings.Split(requiredAWSAcceptanceEnv(t, "TRAWL_E2E_AWS_SOURCE_ENIS"), ",")
	for i := range sources {
		sources[i] = strings.TrimSpace(sources[i])
		if sources[i] == "" {
			t.Fatalf("TRAWL_E2E_AWS_SOURCE_ENIS contains an empty source at position %d", i)
		}
	}

	ctx := context.Background()
	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(region))
	if err != nil {
		t.Fatalf("loading AWS workload identity for selected acceptance suite: %v", err)
	}
	identity, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		t.Fatalf("calling STS with the selected AWS workload identity: %v", err)
	}
	if got := sdkaws.ToString(identity.Account); got != accountID {
		t.Fatalf("STS account = %q, want TRAWL_E2E_AWS_ACCOUNT_ID %q", got, accountID)
	}

	ec2Client := ec2.NewFromConfig(cfg)
	interfaces, err := ec2Client.DescribeNetworkInterfaces(ctx, &ec2.DescribeNetworkInterfacesInput{
		NetworkInterfaceIds: sources,
	})
	if err != nil {
		t.Fatalf("describing selected source ENIs: %v", err)
	}
	if len(interfaces.NetworkInterfaces) != len(sources) {
		t.Fatalf("AWS returned %d source ENIs, want %d exact prerequisites", len(interfaces.NetworkInterfaces), len(sources))
	}
	targets, err := ec2Client.DescribeTrafficMirrorTargets(ctx, &ec2.DescribeTrafficMirrorTargetsInput{
		TrafficMirrorTargetIds: []string{targetID},
	})
	if err != nil {
		t.Fatalf("describing selected Traffic Mirror target: %v", err)
	}
	if len(targets.TrafficMirrorTargets) != 1 ||
		sdkaws.ToString(targets.TrafficMirrorTargets[0].TrafficMirrorTargetId) != targetID {
		t.Fatalf("Traffic Mirror target %q was not returned exactly once", targetID)
	}
}

func requiredAWSAcceptanceEnv(t *testing.T, name string) string {
	t.Helper()
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		t.Fatalf("%s is required after TRAWL_E2E_AWS=1 selects the AWS suite", name)
	}
	return value
}

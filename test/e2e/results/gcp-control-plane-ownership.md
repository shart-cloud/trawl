# GCP control-plane ownership investigation

**Date**: 2026-09-21

**Task**: T062

**Result**: Prerequisite failed; ownership matrix not started

## Scope

An operator authorized a low-cost control-plane smoke test in a new disposable
Google Cloud project. The test was intentionally limited to empty VPC networks
and Network Security Integration (NSI) control-plane resources. It did not
authorize virtual machines, load balancers, mirroring deployments, collectors,
or packet traffic.

Project ID, project number, billing account, and human identity are redacted
from this committed record. The interactive transcript remains outside the
repository.

## Before inventory

The newly created standalone project was active and billing-enabled. The human
bootstrap identity could list and administer it. The Compute Engine, Network
Security, and Cloud Monitoring APIs were enabled successfully.

Enabling Compute Engine created the provider's `default` VPC. Before the test
created its named resources, the project had:

- no Compute Engine instances;
- no global network firewall policy created by the test;
- no mirroring deployment group;
- no mirroring endpoint group or endpoint-group association; and
- no security profile or security profile group.

The test then created two empty custom-mode VPCs, one producer and one
consumer. Their names and descriptions carried a `trawl` smoke-test prefix,
purpose, owner, and expiry. Neither network had a subnet, instance, firewall
rule, or load balancer.

## Observed prerequisite failure

Creating the first NSI resource, a global mirroring deployment group referencing
the empty producer VPC, failed synchronously:

```text
INVALID_ARGUMENT: The request was invalid: project does not belong to an organization
field: mirroring_deployment_group
```

The request used the stable `gcloud network-security
mirroring-deployment-groups create` command and a project-scoped resource name.
The caller was able to create networks and enable services in the same project,
so the failure was not treated as generic authentication or project-owner
failure.

Current Google documentation describes mirroring deployment groups as global
project-level resources and documents project-level IAM. Its create guide does
not state that the containing project must belong to a Google Cloud
organization. The live API nevertheless rejected a billing-enabled standalone
project on that basis. This is a measured prerequisite and a documentation gap,
not evidence that every organization project is eligible.

No deployment group was created. Because every remaining endpoint, profile,
policy, rule, priority-contention, and retry case depended on that producer
resource, the investigation stopped. It did not substitute legacy VPC Packet
Mirroring or claim that a control-plane read proved packet coverage.

## Cleanup proof

Both test-created VPCs were deleted successfully. A subsequent inventory showed:

- only the provider-created `default` VPC;
- zero Compute Engine instances;
- zero mirroring deployment groups;
- zero mirroring endpoint groups; and
- zero mirroring endpoint-group associations.

The disposable project was then scheduled for deletion, and the local gcloud
default project was cleared. Google reported that the project deletion can be
undone for a limited recovery period. There is no surviving test-owned cloud
resource outside that deleted project.

## Cost boundary

The run created no VM, disk, load balancer, mirroring deployment, collector, or
successful NSI deployment group. It sent no mirrored traffic, so it incurred no
NSI deployment-hour or mirrored-data usage attributable to the test. API
enablement and empty VPC creation are not evidence of a billable packet path;
the provider billing export remains the authority for any account-level charge.

## Consequence

T062 remains incomplete. Repeat it only in an isolated, billing-enabled project
that already belongs to a Google Cloud organization. The repeat must still run
the complete F01-F16 matrix in
`specs/003-cloud-fabric/gcp-control-plane-plan.md`; successful project creation
or organization membership is only a prerequisite, not a pass.

References:

- [Create and manage mirroring deployment groups](https://docs.cloud.google.com/network-security-integration/docs/out-of-band/configure-deployment-groups)
- [Mirroring deployment groups overview](https://docs.cloud.google.com/network-security-integration/docs/out-of-band/deployment-groups-overview)

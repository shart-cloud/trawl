# GCP workload identity investigation

**Date**: 2026-09-21

**Task**: T063

**Result**: Prerequisite failed; experiment not started

## Scope

An operator explicitly authorized a light GCP smoke test in one named project.
Before mutation, the investigation attempted a read-only inventory of billing
attachment, project state, enabled services, VPC networks, instances, global
network firewall policies, legacy packet-mirroring policies, and NSI endpoint
and deployment groups.

Project ID, project number, billing account, and human identity are redacted
from this committed record. The interactive transcript remains outside the
repository.

## Observed result

The active human credential was accepted by Google authentication but lacked
the permissions needed for the read-only preflight:

```text
cloudresourcemanager.projects.get
serviceusage.services.list
compute.networks.list
compute.instances.list
compute.firewallPolicies.list
compute.packetMirrorings.list
```

The caller also could not read the project's billing attachment. The Network
Security API reported `SERVICE_DISABLED`; the non-interactive inventory did
not enable it.

A follow-up identity probe found two cached Google accounts. The newly active
account could list other projects but did not list the authorized test project.
The other cached account could not be tested because its refresh token had
expired with `invalid_grant`. This makes an unintended active account the
current root cause; no evidence presently supports an organization deny-policy
or propagation explanation.

Because the project inventory was incomplete, the investigation could not
prove that the project was isolated, that no existing policy would contend, or
that billing and quotas were ready. It therefore performed no create, update,
enable, associate, or delete operation.

## Cost and cleanup

No cloud resource was created and no API was enabled. There is no experiment
resource to clean up and no NSI, load-balancer, VM, disk, or mirrored-data
charge attributable to this attempt.

## Remedy

Reauthenticate the cached principal that administers the authorized test
project and make it active, then repeat the project-list and project-describe
checks before the broader inventory. Alternatively, grant the current principal
enough read access to complete the inventory. The read-only preflight needs, at
minimum, project/service-usage visibility plus Compute network, instance,
firewall-policy, legacy packet-mirroring, Network Security, Monitoring, and
billing-attachment visibility.

Only after the read-only inventory succeeds should a human bootstrap principal
enable APIs and provision disposable infrastructure. The eventual Trawl
runtime principal remains narrower and must be tested separately according to
`specs/003-cloud-fabric/gcp-identity-plan.md`; this failed human preflight is not
evidence for or against either workload-federation path.

T063 remains incomplete.

## Follow-up: disposable standalone project

Later on 2026-09-21, the active human identity successfully created and
administered a new billing-enabled disposable project, enabled the required
APIs, inventoried it, and created two empty VPCs. This resolved the earlier
human-account ambiguity for that new project, but it did not exercise either
Kubernetes workload-federation path.

The Network Security API rejected the first mirroring deployment group because
the standalone project did not belong to an organization. The resources and
project were cleaned up as recorded in
`test/e2e/results/gcp-control-plane-ownership.md`. T063 therefore remains
incomplete: successful human project administration is not workload identity,
and an organization-eligible project is now also a prerequisite for the
method-level permission experiment.

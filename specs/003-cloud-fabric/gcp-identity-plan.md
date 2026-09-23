# GCP Workload Identity and Permission Plan

**Date**: 2026-09-21

**Task**: T057

**Status**: Least-privilege design; not yet validated against a live project

## Boundary

Identity is installation configuration, never `PortMirror` desired state. A
resource author cannot select a Google service account, workload identity pool,
credential file, token audience, or project by supplying object fields.

The only candidate runtime writer is the controller manager. Sensors,
collectors, analyzers, the event worker, gateway, and capture runner do not need
GCP control-plane permission. In particular, a GENEVE collector holds packet
privilege but no cloud mutation identity, preserving the project's separation
between privilege and API tokens.

No service-account JSON key is accepted in a Kubernetes Secret, environment
variable, `PortMirror`, image, or example. Both supported paths produce
short-lived credentials through Application Default Credentials (ADC).

## Administrative identities are separate

The experiment and any future installation have three distinct principals:

| Principal | Purpose | Lifetime |
|---|---|---|
| Bootstrap administrator | create projects, APIs, networks, endpoint/profile chain, producer deployment, workload federation, and IAM bindings | human-controlled setup only |
| Trawl controller | read dependencies and effective state; if later authorized, mutate only one owned mirroring rule | Kubernetes workload identity |
| Collector | receive GENEVE packets and export bounded counters/evidence | no Google control-plane access unless a separate evidence sink explicitly requires it |

Bootstrap roles must never be granted to the controller merely because the
experiment used them. The controller must not receive Owner, Editor, Compute
Security Admin, Network Security Admin, Mirroring Deployment Admin, Mirroring
Endpoint Admin, Service Account Admin, or Workload Identity Pool Admin.

## Path A: Workload Identity Federation for GKE

Use the GKE-managed workload identity pool. Grant access directly to the
Kubernetes ServiceAccount principal when every required API supports federated
principals. Use service-account impersonation only for an API proven not to
support direct access or for a VPC Service Controls boundary that requires it.

The trust subject must include the installation's project pool, Trawl
namespace, and controller-manager ServiceAccount. A namespace-wide principal
set is too broad. Enabling Workload Identity Federation grants no permission by
itself; IAM bindings remain explicit on the consumer and producer projects.

The current controller-manager pod is not host-networked, which is necessary
for the ordinary GKE metadata-server path. GKE documents that general
`hostNetwork: true` pods bypass Workload Identity Federation for GKE and reach
the Compute Engine metadata server. Therefore this identity must never be
moved into a sensor or collector pod merely to simplify deployment.

NetworkPolicy must permit the documented GKE metadata-server endpoints for the
selected dataplane. Authentication calls can fail for the first seconds of a
new pod; clients use bounded credential-refresh retries without treating an
initial failure as absence of permission.

Reference: [Workload Identity Federation for GKE](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/workload-identity)

## Path B: Talos or another self-managed Kubernetes cluster

Use IAM Workload Identity Federation with an OIDC provider and a projected
Kubernetes ServiceAccount token:

1. Configure or upload the cluster issuer/JWKS according to the federation
   threat model. The cluster need not expose its API server publicly when a
   local JWKS is used.
2. Map `assertion.sub` to `google.subject` and require an attribute condition
   for the exact issuer, namespace, and `controller-manager` ServiceAccount.
3. Project a token for the exact provider audience, with a bounded expiration,
   into the manager container only.
4. Mount the external-account ADC configuration from a ConfigMap. It contains
   no private key and names the token file and STS audience.
5. Set `GOOGLE_APPLICATION_CREDENTIALS` only in the manager container.
6. Prefer direct resource access. If impersonation is necessary, grant
   `roles/iam.workloadIdentityUser` on one dedicated IAM service account to the
   exact federated subject; grant the cloud permissions to that service account
   and no other workload.

The audience is:

```text
https://iam.googleapis.com/projects/<POOL_PROJECT_NUMBER>/locations/global/workloadIdentityPools/<POOL_ID>/providers/<PROVIDER_ID>
```

Project number, not mutable project display name, identifies the pool. The ADC
configuration and token volume are installation artifacts, not API fields.

Reference: [Workload Identity Federation with Kubernetes](https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-kubernetes)

## Candidate runtime permissions

The following is the maximum candidate set for the rule-only ownership model.
T063 must call each required method and remove every permission that is not
actually needed. Predefined roles are references for permission discovery, not
the expected production grant.

### Consumer project reads

```text
resourcemanager.projects.get
serviceusage.services.get
compute.projects.get
compute.networks.get
compute.networks.getEffectiveFirewalls
compute.instances.get
compute.instances.list
compute.instances.getEffectiveFirewalls
compute.instances.listEffectiveTags
compute.instances.listTagBindings
compute.firewallPolicies.get
compute.firewallPolicies.list
compute.globalOperations.get
compute.packetMirrorings.get
compute.packetMirrorings.list
networksecurity.mirroringEndpointGroups.get
networksecurity.mirroringEndpointGroups.list
networksecurity.mirroringEndpointGroupAssociations.get
networksecurity.mirroringEndpointGroupAssociations.list
networksecurity.securityProfiles.get
networksecurity.securityProfileGroups.get
monitoring.metricDescriptors.get
monitoring.timeSeries.list
```

TagValue and TagBinding read permissions must be added only after the live API
probe identifies the exact resource-manager methods needed to resolve the
selected target and its effective binding. The broad ability to create, delete,
or modify tags is forbidden.

### Producer project reads

```text
resourcemanager.projects.get
serviceusage.services.get
compute.forwardingRules.get
compute.regionBackendServices.get
compute.regionHealthChecks.get
compute.instanceGroups.get
compute.instanceGroups.listInstances
networksecurity.mirroringDeploymentGroups.get
networksecurity.mirroringDeploymentGroups.list
networksecurity.mirroringDeployments.get
networksecurity.mirroringDeployments.list
networksecurity.operations.get
```

The exact health-query permission is added after the selected backend API is
known. No instance create/update/delete, group membership mutation, health-check
mutation, or forwarding-rule mutation belongs to the runtime identity.

### The only candidate write

```text
compute.firewallPolicies.update
compute.globalOperations.get
```

Google documents `compute.firewallPolicies.update` for mirroring-rule changes.
That permission affects the shared policy rather than a single priority and is
therefore materially broader than Trawl's logical ownership. T063 must test
whether an IAM Condition can narrow it to the exact policy resource. There is
no assumption that it can constrain an integer rule priority. If the effective
grant permits association changes, firewall enforcement-rule changes, or
unrelated mirroring-rule changes through the same API, the least-privilege gate
remains unresolved even when controller code promises not to call them.

References:

- [Create and manage mirroring rules](https://docs.cloud.google.com/network-security-integration/docs/out-of-band/create-manage-mirroring-rules)
- [Compute Engine roles and permissions](https://docs.cloud.google.com/iam/docs/roles-permissions/compute)
- [Network Security roles and permissions](https://docs.cloud.google.com/iam/docs/roles-permissions/networksecurity)
- [Cloud Monitoring access control](https://docs.cloud.google.com/monitoring/access-control)

## Token and impersonation boundaries

- Token audience is exact; the default Kubernetes API audience is rejected.
- Federation attribute conditions bind issuer, namespace, and ServiceAccount.
- Access tokens are short-lived and refreshed by ADC; they are never logged,
  placed in status, or committed as evidence.
- Service-account impersonation, if required, uses one dedicated account and no
  delegation chain.
- Consumer and producer permissions are separate project bindings. A producer
  read does not imply consumer mutation and vice versa.
- Cross-organization use requires an explicit organization-policy and VPC
  Service Controls review. Failure is authorization failure, never dependency
  absence.
- Audit evidence records principal subject, target project number, method,
  resource identity, and result, but not bearer tokens or credential config.

## Negative permission tests

T063 must prove the runtime principal is denied all of these representative
operations:

- create/delete/associate a global network firewall policy;
- add, remove, or change ordinary allow/deny firewall rules;
- create, update, or delete endpoint groups, associations, security profiles,
  security profile groups, deployment groups, or deployments;
- bind or unbind secure tags;
- create/delete/update VMs, instance groups, forwarding rules, backend
  services, health checks, routes, subnets, or networks;
- create or delete legacy VPC Packet Mirroring policies;
- change IAM policies or mint service-account keys; and
- read unrelated Secret Manager secrets, logs, storage objects, or project
  billing data.

A denied unrelated operation is expected evidence. A missing permission needed
for the declared read set is a failed prerequisite with the exact method and
remedy, not a skip.

## Validation outcomes

The identity plan advances only if both applicable paths obtain short-lived
credentials, all required reads succeed, the single candidate write is scoped
to the intended policy as narrowly as GCP allows, and negative operations are
denied. If `compute.firewallPolicies.update` cannot be acceptably constrained,
the result is a documented least-privilege limitation requiring explicit
security review; it is not solved with a project-wide administrator role.

T063 records redacted evidence in
`test/e2e/results/gcp-workload-identity.md`.

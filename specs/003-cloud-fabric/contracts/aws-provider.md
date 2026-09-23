# Provider Contract: AWS VPC Traffic Mirroring

## Boundary

The provider may call only STS identity, EC2 describe, EC2 Traffic Mirroring,
and CloudWatch metric APIs. It must not mutate source ENIs, instances, targets,
load balancers, routes, security groups, subnets, or VPCs.

The package accepts plain typed values and AWS clients. It does not import a
Kubernetes client, read a Secret, write status, or commit audit records.

## Ownership

Owned resources have all four tags:

```text
trawl.cloud/managed-by=trawl
trawl.cloud/portmirror-uid=<UID>
trawl.cloud/portmirror-namespace=<namespace>
trawl.cloud/portmirror-name=<name>
```

Only the UID establishes ownership. A same-name/different-UID resource is
foreign. Missing or conflicting ownership tags make a resource foreign; they
never authorize adoption or deletion.

## Observe

`Observe` must complete all pages for:

1. STS caller identity;
2. exact source ENIs;
3. exact target;
4. sessions on every requested source;
5. sessions tagged with the declaration UID, including sessions whose source
   is no longer desired;
6. filters tagged with the UID; and
7. rules attached to every owned filter.

The result includes duplicates and malformed resources rather than normalizing
them away. Pure matching/planning decides whether they are drift and which one
is safe to delete. A failed or incomplete call returns an error and no
authoritative absence claim.

## Match

A request matches only when:

- STS account equals the expected account;
- every exact dependency exists in the requested region;
- exactly one UID-owned filter exists;
- the filter contains exactly the required accept-all IPv4 and IPv6 rules for
  the requested direction and no coverage-narrowing rule;
- each source has exactly one UID-owned session with session number 1, the
  owned filter, the requested target, and no packet-length truncation requested
  by Trawl;
- no UID-owned session refers to a no-longer-desired source; and
- no requested source has an unowned session.

## Plan and apply

The provider returns at most one next mutation. The order is deterministic:

1. reject account/dependency/external-session conflicts;
2. delete unsafe duplicates or obsolete owned sessions;
3. delete obsolete or incorrect owned rules;
4. delete duplicate owned filters after their dependents are gone;
5. create the missing filter;
6. create missing rules in logical-key order; and
7. create missing sessions in source-ID order.

Each create carries ownership tags in the create request and a deterministic
client token. `Apply` executes exactly the supplied mutation and no hidden
follow-up call. The controller audits, applies, and re-observes on separate
steps.

Deletion planning is sessions, rules, then filters. Absence after a successful
delete response is not assumed; the finalizer waits for a later complete read.

## Failure classification

Provider errors are mapped to closed categories without exposing credentials or
unbounded AWS error text in metric labels:

- `IdentityMismatch`
- `DependencyMissing`
- `SourceUnsupported`
- `ExternalSourceConflict`
- `AuthorizationFailed`
- `Throttled`
- `EventuallyConsistent`
- `ProviderUnavailable`
- `ProviderRefused`
- `ObservedStateAmbiguous`

Sanitized detail may appear in the condition message and audit ledger. The
reason remains one of the closed values registered in `AllReasons()`.

## Metrics

Active session count is derived from the same complete EC2 observation used for
status. CloudWatch data is queried by EC2 instance ID. It may be copied into a
declaration only after proving that every mirrored ENI contributing to that
instance metric is owned by the declaration for the complete window. Otherwise
mirrored and skipped byte pointers remain nil.

Provider resource IDs, ENIs, account IDs, instance IDs, and target IDs are
forbidden as Prometheus or Loki index labels.

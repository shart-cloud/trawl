# Data Model: AWS Cloud Fabric

## Kubernetes desired state

### `PortMirrorSpec`

The existing resource becomes a discriminated provider union.

| Field | Type | AWS rule | MikroTik compatibility |
|---|---|---|---|
| `provider` | enum | `AWSVPC` | Existing `MikroTikRouterOS7` unchanged |
| `deviceRef` | optional local reference | Forbidden | Required and immutable |
| `aws` | optional `AWSMirrorScope` | Required | Forbidden |
| `sources` | set of 1-48 strings | Each is exact `eni-*` | Existing port validation unchanged |
| `target` | string | Exact pre-existing `tmt-*`; immutable | Existing port validation and mutability unchanged |
| `direction` | enum, default `Both` | `Both`, `Ingress`, `Egress` | Existing meaning unchanged |

### `AWSMirrorScope`

| Field | Type | Validation | Mutability |
|---|---|---|---|
| `accountID` | string | exactly 12 decimal digits | immutable |
| `region` | string | AWS region-name syntax, max 32 | immutable |

The scope contains no role ARN, access key, secret key, session token, web
identity token path, or Kubernetes Secret reference. Credential selection is an
installation concern.

## Provider desired graph

For PortMirror UID `U`, sources `S`, target `T`, and direction `D`:

```text
Filter(U)
├── Rule(U, ingress, IPv4)  when D is Both or Ingress
├── Rule(U, ingress, IPv6)  when D is Both or Ingress
├── Rule(U, egress, IPv4)   when D is Both or Egress
├── Rule(U, egress, IPv6)   when D is Both or Egress
├── Session(U, S[0]) -> T
├── Session(U, S[1]) -> T
└── ...
```

Every node carries the UID ownership tag. Sessions reference the one owned
filter, the pre-existing target, and one exact source. Session number is `1`
only after observation proves the source has no external session.

## Provider observation

`aws.Observation` is an immutable input to pure matching and planning.

| Field | Meaning |
|---|---|
| `identity.accountID` | STS-observed account, never copied from spec |
| `region` | client region used for the read |
| `sources` | each requested ENI's existence, attachment instance, and support facts |
| `target` | provider-observed target identity and existence |
| `filter` | zero or one UID-owned filter plus observed tags |
| `rules` | every rule attached to the owned filter |
| `sessions` | every UID-owned session relevant to the declaration |
| `externalSessions` | sessions on requested sources carrying a different or no Trawl UID |
| `observedAt` | completion time of the successful read set |

An incomplete paginated read is an error, not an observation. Absence is a
valid observation only after the corresponding describe call succeeds.

## Provider mutation

One reconciliation may apply at most one `aws.Mutation`.

| Field | Meaning |
|---|---|
| `verb` | closed enum `Create` or `Delete` |
| `kind` | `TrafficMirrorFilter`, `TrafficMirrorFilterRule`, or `TrafficMirrorSession` |
| `logicalKey` | stable key such as `filter`, `rule/ingress/ipv4`, or `session/eni-abc` |
| `providerID` | required for delete; absent before create |
| `sourceID` | session source when applicable |
| `desiredFingerprint` | hash of security-relevant request fields |
| `clientToken` | deterministic token for create idempotency |

Planning order is deterministic. Creation is filter, required rules, then
sessions ordered by source ID. Convergence removes obsolete sessions and rules
before adding replacements. Deletion is sessions, rules, filter. A plan is
recomputed from a fresh observation after every mutation.

## Kubernetes observed state

### Existing fields

`observedGeneration`, `phase`, `observedSources`, `observedTarget`,
`lastVerifiedTime`, and `conditions` retain their meaning. `deviceIdentity`
remains physical-provider-specific for compatibility.

### New fields

| Field | Type | Meaning |
|---|---|---|
| `observedDirection` | direction | Provider-observed rule coverage; empty when unverifiable |
| `providerIdentity` | string | `aws/<account>/<region>` from STS and client configuration |
| `providerResources` | map-list | Owned kind/logical key/provider ID; structured, not metric labels |
| `usage` | optional `MirrorUsageStatus` | Provider-observed usage and measurement scope |

### `ProviderResourceStatus`

| Field | Type | Rule |
|---|---|---|
| `kind` | closed enum | Filter, FilterRule, or Session |
| `logicalKey` | string | stable within one declaration |
| `id` | string | AWS-observed identifier |

The list is keyed by `logicalKey`; duplicate logical resources make the mirror
degraded rather than choosing one silently.

### `MirrorUsageStatus`

| Field | Type | Nil/zero semantics |
|---|---|---|
| `billingBasis` | enum | `ActiveSessionHour` for AWS |
| `activeSessions` | pointer integer | nil = not observed; 0 = observed none |
| `mirroredBytes` | pointer integer | nil = unavailable/not attributable; 0 = measured zero |
| `skippedBytes` | pointer integer | same distinction |
| `windowStart` / `windowEnd` | optional time | present only with byte measurements |
| `observedAt` | time | provider observation time |
| `scope` | enum | `Declaration` only when attribution is proved |

No price, currency, inferred charge, or projected spend is stored.

## Audit extension

`audit.Record` receives optional `providerResources` entries:

| Field | Meaning |
|---|---|
| `provider` | closed provider name, initially `AWSVPC` |
| `accountID` | expected and STS-verified AWS account |
| `region` | AWS region |
| `kind` | provider resource kind |
| `logicalKey` | stable intent identity |
| `id` | provider ID when observed |

These fields are ledger payload only. Loki indexing and Prometheus labels keep
their existing closed low-cardinality dimensions.

## State transitions

```text
Pending --full provider read matches--> Active
Pending --next mutation exists--------> Pending (audit, one write, requeue)
Active  --drift/owned resource absent-> Degraded
Any     --invalid/dependency/auth------> Error
Any     --external session------------> Error / ExternalSourceConflict
Deleting --owned resources remain-----> held by finalizer
Deleting --absence verified-----------> finalizer removed
```

No write response transitions directly to `Active`. A read failure does not
erase the last observation timestamp or replace unknown counters with zero; it
sets a current failure condition and leaves the previous observation visibly
stale.

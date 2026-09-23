# CRD Contract: AWS `PortMirror`

## Desired state example

```yaml
apiVersion: trawl.cloud/v1alpha1
kind: PortMirror
metadata:
  name: workload-a-aws
  namespace: trawl-system
spec:
  provider: AWSVPC
  aws:
    accountID: "123456789012"
    region: us-east-2
  sources:
    - eni-0123456789abcdef0
  target: tmt-0123456789abcdef0
  direction: Both
```

This object selects no credential. The controller-manager's platform workload
identity is used and its STS account must equal `spec.aws.accountID`.

## Provider union

| `provider` | `deviceRef` | `aws` | Source/target meaning |
|---|---|---|---|
| `MikroTikRouterOS7` | required | forbidden | switch port names |
| `AWSVPC` | forbidden | required | ENI IDs and Traffic Mirror target ID |

Exactly one provider configuration is valid. The structural schema and exported
`ValidatePortMirrorSpec` enforce the same rules. This duplicate enforcement is
intentional: restored etcd objects may never have passed through admission.

## AWS validation

- `aws.accountID` matches `^[0-9]{12}$`.
- `aws.region` is 1-32 characters and matches
  `^[a-z]{2}(-[a-z0-9]+)+-[0-9]+$`.
- Every source matches `^eni-[0-9a-f]+$`.
- Target matches `^tmt-[0-9a-f]+$`.
- Sources remain a set with 1-48 entries.
- Direction is `Both`, `Ingress`, or `Egress`; omission defaults to `Both`.
- Provider, AWS account, AWS region, and AWS target are immutable.
- AWS sources and direction remain mutable and converge through owned-resource
  replacement.

The existing target-not-in-sources rule remains valid for physical providers;
AWS prefixes make overlap impossible but do not weaken the rule.

## Observed state example

```yaml
status:
  observedGeneration: 3
  phase: Active
  observedSources:
    - eni-0123456789abcdef0
  observedTarget: tmt-0123456789abcdef0
  observedDirection: Both
  providerIdentity: aws/123456789012/us-east-2
  providerResources:
    - kind: TrafficMirrorFilter
      logicalKey: filter
      id: tmf-0123456789abcdef0
    - kind: TrafficMirrorFilterRule
      logicalKey: rule/ingress/ipv4
      id: tmfr-0123456789abcdef0
    - kind: TrafficMirrorSession
      logicalKey: session/eni-0123456789abcdef0
      id: tms-0123456789abcdef0
  usage:
    billingBasis: ActiveSessionHour
    activeSessions: 1
    observedAt: "2026-09-20T18:00:00Z"
  lastVerifiedTime: "2026-09-20T18:00:00Z"
  conditions:
    - type: ProviderReachable
      status: "True"
      reason: AWSProviderReachable
    - type: MirrorConfigured
      status: "True"
      reason: MirrorConfigured
```

The actual condition names and reasons are a closed enum in
`internal/status/conditions.go`; every new reason must also appear in
`AllReasons()`.

## Truth rules

- `Active` requires a successful full read confirming the STS account,
  dependencies, one owned filter, the exact direction/family rule set, and one
  matching owned session per source with no duplicate or external session.
- A successful create/delete response changes no phase by itself.
- `lastVerifiedTime` advances only after a complete successful provider read.
- Provider IDs in status were observed from AWS; they are never predicted.
- `activeSessions: 0` means AWS was read and reported zero. Omission means it
  was not measured.
- Byte fields are omitted unless attribution to this declaration is proved for
  the complete stated window.
- A read error retains the last observation as stale historical evidence and
  sets a current false/unknown condition; it does not replace it with desired
  values.

## Compatibility and rollback

Existing MikroTik YAML remains valid and serialized fields retain their
meaning. The only relaxation is that `deviceRef` is structurally optional so
the provider union can require it conditionally.

Before rolling back to a controller that predates `AWSVPC`, every AWS
PortMirror must be deleted and its finalizer allowed to prove zero owned AWS
resources. Rolling back first can strand billable sessions that the old
controller cannot understand.

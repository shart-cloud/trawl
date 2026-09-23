# Quickstart: Validate an AWS Cloud `PortMirror`

This is the release acceptance path, not a local mock. It mutates AWS Traffic
Mirroring resources and can incur active-session, transfer, and collector
charges. It never provisions or changes the source ENIs or collector target.

## Prerequisites

- Trawl is deployed with the AWS-capable controller and regenerated CRD.
- The controller ServiceAccount has platform workload identity and the reviewed
  policy derived from `contracts/aws-iam-policy.json`.
- One AWS account and region contain:
  - 1-48 Traffic Mirroring-compatible source ENIs;
  - one pre-existing `tmt-*` target with a working path from every source; and
  - a collector that can decapsulate VXLAN and feed a separately declared
    `NetworkTap`.
- The operator shell has `aws`, `kubectl`, `jq`, and `envsubst` for validation.
- No source ENI participates in an existing Traffic Mirror session.

Set the exact test inputs. The shell's required-value expansion makes a missing
prerequisite fail immediately rather than silently reducing coverage.

```bash
export AWS_ACCOUNT_ID=123456789012
export AWS_REGION=us-east-2
export AWS_SOURCE_ENI=eni-0123456789abcdef0
export AWS_TRAFFIC_MIRROR_TARGET=tmt-0123456789abcdef0
export TRAWL_NAMESPACE=trawl-system
export TRAWL_MIRROR_NAME=aws-acceptance

: "${AWS_ACCOUNT_ID:?set the expected account}"
: "${AWS_REGION:?set the region}"
: "${AWS_SOURCE_ENI:?set one exact source ENI}"
: "${AWS_TRAFFIC_MIRROR_TARGET:?set the pre-existing target}"
```

Verify that the operator and controller are intentionally pointed at the same
account and that the dependencies exist.

```bash
test "$(aws sts get-caller-identity --query Account --output text)" = "${AWS_ACCOUNT_ID}"
aws ec2 describe-network-interfaces \
  --region "${AWS_REGION}" \
  --network-interface-ids "${AWS_SOURCE_ENI}"
aws ec2 describe-traffic-mirror-targets \
  --region "${AWS_REGION}" \
  --traffic-mirror-target-ids "${AWS_TRAFFIC_MIRROR_TARGET}"
test "$(aws ec2 describe-traffic-mirror-sessions \
  --region "${AWS_REGION}" \
  --filters "Name=network-interface-id,Values=${AWS_SOURCE_ENI}" \
  --query 'length(TrafficMirrorSessions)' --output text)" = 0
```

The last assertion is a safety boundary. Choose another ENI or remove the
external session through its owning system; do not make Trawl take it over.

## Create the declaration

```bash
envsubst <<'EOF' | kubectl apply -f -
apiVersion: trawl.cloud/v1alpha1
kind: PortMirror
metadata:
  name: ${TRAWL_MIRROR_NAME}
  namespace: ${TRAWL_NAMESPACE}
spec:
  provider: AWSVPC
  aws:
    accountID: "${AWS_ACCOUNT_ID}"
    region: ${AWS_REGION}
  sources:
    - ${AWS_SOURCE_ENI}
  target: ${AWS_TRAFFIC_MIRROR_TARGET}
  direction: Both
EOF

kubectl wait --for=jsonpath='{.status.phase}'=Active \
  "portmirror/${TRAWL_MIRROR_NAME}" \
  -n "${TRAWL_NAMESPACE}" --timeout=6m
kubectl get "portmirror/${TRAWL_MIRROR_NAME}" \
  -n "${TRAWL_NAMESPACE}" -o yaml
```

Acceptance requires all of these observations:

- `status.observedGeneration` equals metadata generation;
- observed source, target, and direction equal the request;
- provider identity contains the expected account and region;
- one filter, the complete IPv4/IPv6 direction rule set, and one session per
  ENI appear under provider resources;
- active session count is measured and equals the source count; and
- `Active` follows a provider read timestamp, not merely a create response.

## Prove packet receipt

Generate a distinctive bounded flow through the workload attached to the source
ENI. At the collector, prove that a VXLAN-decapsulated packet with that flow's
tuple and payload marker reached the interface watched by the corresponding
`NetworkTap`. Save the source command, timestamps, tuple, collector record, and
PortMirror status in the acceptance result.

Receiving generic background traffic is insufficient: the evidence must join
the exact generated flow to the declared source.

## Prove idempotence and drift detection

Record the owned resource IDs and controller AWS write-call counter or fake/API
audit evidence. Wait for two resyncs (at least ten minutes). The IDs must be
unchanged and there must be zero additional provider mutations.

For an isolated acceptance account, delete one owned session directly, then
watch Trawl report non-Active before it recreates the missing session through a
new audited mutation. Do not perform this step against shared monitoring.

## Prove external contention

Using a second isolated ENI, create an external session before creating its
PortMirror. The PortMirror must report `ExternalSourceConflict`, create no
filter/rule/session of its own, and leave the external session byte-for-byte
unchanged. Delete the test object and external session afterward.

## Delete and prove cleanup

Capture the Kubernetes UID before deletion; it is the authoritative ownership
tag.

```bash
export TRAWL_MIRROR_UID="$(kubectl get \
  "portmirror/${TRAWL_MIRROR_NAME}" -n "${TRAWL_NAMESPACE}" \
  -o jsonpath='{.metadata.uid}')"

kubectl delete "portmirror/${TRAWL_MIRROR_NAME}" \
  -n "${TRAWL_NAMESPACE}" --wait=true --timeout=6m

test "$(aws ec2 describe-traffic-mirror-sessions \
  --region "${AWS_REGION}" \
  --filters "Name=tag:trawl.cloud/portmirror-uid,Values=${TRAWL_MIRROR_UID}" \
  --query 'length(TrafficMirrorSessions)' --output text)" = 0
test "$(aws ec2 describe-traffic-mirror-filters \
  --region "${AWS_REGION}" \
  --filters "Name=tag:trawl.cloud/portmirror-uid,Values=${TRAWL_MIRROR_UID}" \
  --query 'length(TrafficMirrorFilters)' --output text)" = 0

aws ec2 describe-network-interfaces \
  --region "${AWS_REGION}" \
  --network-interface-ids "${AWS_SOURCE_ENI}"
aws ec2 describe-traffic-mirror-targets \
  --region "${AWS_REGION}" \
  --traffic-mirror-target-ids "${AWS_TRAFFIC_MIRROR_TARGET}"
```

The final two calls must show the original dependencies still present and
unchanged. The audit ledger must contain an allowed and succeeded/failed pair
for each provider mutation, including the logical and observed AWS resource
identity.

If deletion times out, do not remove the finalizer. Restore provider or audit
access and let reconciliation prove cleanup. Manual finalizer removal abandons
potentially billable mirroring and invalidates the acceptance result.

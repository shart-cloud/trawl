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

package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	trawlv1alpha1 "trawl.cloud/trawl/api/v1alpha1"
	"trawl.cloud/trawl/internal/admission"
	"trawl.cloud/trawl/internal/audit"
	awsfabric "trawl.cloud/trawl/internal/fabric/aws"
	"trawl.cloud/trawl/internal/sanitize"
	"trawl.cloud/trawl/internal/status"
)

// AWSMirrorProvider is the narrow cloud boundary the controller coordinates.
// The provider reads and applies; Kubernetes ownership, audit ordering,
// finalization, and status truth remain controller responsibilities.
type AWSMirrorProvider interface {
	Observe(context.Context, awsfabric.Desired) (awsfabric.Observation, error)
	ObserveOwned(context.Context, awsfabric.Desired) (awsfabric.Observation, error)
	Apply(context.Context, awsfabric.Mutation) error
}

const maxAWSProviderResourcesInStatus = 64

func (r *PortMirrorReconciler) reconcileAWS(
	ctx context.Context,
	mirror *trawlv1alpha1.PortMirror,
) (ctrl.Result, error) {
	if errs := admission.ValidatePortMirrorSpec(&mirror.Spec); len(errs) > 0 {
		return r.fail(ctx, mirror, status.ReasonInvalidSpec, errs.ToAggregate())
	}
	provider := r.AWS
	if provider == nil && r.AWSForRegion != nil {
		provider = r.AWSForRegion(mirror.Spec.AWS.Region)
	}
	if provider == nil {
		if !mirror.DeletionTimestamp.IsZero() && !controllerutil.ContainsFinalizer(mirror, portMirrorFinalizer) {
			return ctrl.Result{}, nil
		}
		return r.fail(ctx, mirror, status.ReasonProviderUnavailable,
			errors.New("AWSVPC is valid but this controller does not have the AWS provider wired"))
	}
	if !mirror.DeletionTimestamp.IsZero() {
		return r.reconcileAWSDeletion(ctx, mirror, provider)
	}

	desired := desiredAWS(mirror)
	observed, err := provider.Observe(ctx, desired)
	if err != nil {
		return r.failAWS(ctx, mirror, err)
	}
	r.projectAWSObservation(mirror, observed)
	mutation, complete, err := awsfabric.NextMutation(desired, observed, false)
	if err != nil {
		return r.failAWS(ctx, mirror, err)
	}

	// Persist the cleanup guard in a separate Kubernetes transaction before the
	// first external write. If the manager dies after this update, the next
	// reconcile can safely discover by UID; if the update fails, AWS is untouched.
	if !controllerutil.ContainsFinalizer(mirror, portMirrorFinalizer) {
		controllerutil.AddFinalizer(mirror, portMirrorFinalizer)
		if err := r.Update(ctx, mirror); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{Requeue: true}, nil
	}

	if complete {
		return r.reportAWS(ctx, mirror, observed, true, "AWS reports the complete requested mirror")
	}
	if err := r.auditAWSMutation(ctx, mirror, mutation, audit.ActionPortMirrorConfigure,
		audit.DecisionAllowed, "applying one AWS Traffic Mirroring mutation"); err != nil {
		return r.fail(ctx, mirror, status.ReasonAuditUnavailable, err)
	}
	if err := provider.Apply(ctx, mutation); err != nil {
		if auditErr := r.auditAWSMutation(ctx, mirror, mutation, audit.ActionPortMirrorConfigure,
			audit.DecisionFailed, sanitize.Error(err).Error()); auditErr != nil {
			return r.fail(ctx, mirror, status.ReasonAuditUnavailable, auditErr)
		}
		return r.failAWS(ctx, mirror, err)
	}
	if err := r.auditAWSMutation(ctx, mirror, mutation, audit.ActionPortMirrorConfigure,
		audit.DecisionSucceeded, "AWS accepted the mutation; provider read-back is still required"); err != nil {
		return r.fail(ctx, mirror, status.ReasonAuditUnavailable, err)
	}
	return r.reportAWS(ctx, mirror, observed, false,
		"one AWS mutation was accepted; waiting for a later complete provider read")
}

func (r *PortMirrorReconciler) reconcileAWSDeletion(
	ctx context.Context,
	mirror *trawlv1alpha1.PortMirror,
	provider AWSMirrorProvider,
) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(mirror, portMirrorFinalizer) {
		return ctrl.Result{}, nil
	}
	desired := desiredAWS(mirror)
	observed, err := provider.ObserveOwned(ctx, desired)
	if err != nil {
		return r.failAWS(ctx, mirror, err)
	}
	mutation, complete, err := awsfabric.NextMutation(desired, observed, true)
	if err != nil {
		return r.failAWS(ctx, mirror, err)
	}
	if complete {
		controllerutil.RemoveFinalizer(mirror, portMirrorFinalizer)
		return ctrl.Result{}, r.Update(ctx, mirror)
	}
	if err := r.auditAWSMutation(ctx, mirror, mutation, audit.ActionPortMirrorRevert,
		audit.DecisionAllowed, "removing one AWS Traffic Mirroring resource"); err != nil {
		return r.fail(ctx, mirror, status.ReasonAuditUnavailable, err)
	}
	if err := provider.Apply(ctx, mutation); err != nil {
		if auditErr := r.auditAWSMutation(ctx, mirror, mutation, audit.ActionPortMirrorRevert,
			audit.DecisionFailed, sanitize.Error(err).Error()); auditErr != nil {
			return r.fail(ctx, mirror, status.ReasonAuditUnavailable, auditErr)
		}
		return r.failAWS(ctx, mirror, err)
	}
	if err := r.auditAWSMutation(ctx, mirror, mutation, audit.ActionPortMirrorRevert,
		audit.DecisionSucceeded, "AWS accepted deletion; absence still requires a later read"); err != nil {
		return r.fail(ctx, mirror, status.ReasonAuditUnavailable, err)
	}
	return ctrl.Result{Requeue: true}, nil
}

func desiredAWS(mirror *trawlv1alpha1.PortMirror) awsfabric.Desired {
	direction := awsfabric.Direction(mirror.Spec.Direction)
	if direction == "" {
		direction = awsfabric.DirectionBoth
	}
	return awsfabric.Desired{
		UID: string(mirror.UID), Namespace: mirror.Namespace, Name: mirror.Name,
		AccountID: mirror.Spec.AWS.AccountID, Region: mirror.Spec.AWS.Region,
		Sources: mirror.Spec.Sources, TargetID: mirror.Spec.Target, Direction: direction,
	}
}

func (r *PortMirrorReconciler) auditAWSMutation(
	ctx context.Context,
	mirror *trawlv1alpha1.PortMirror,
	mutation awsfabric.Mutation,
	action, decision, message string,
) error {
	if r.Audit == nil {
		return errors.New("no audit committer, so an AWS provider change cannot be recorded")
	}
	actor := r.defaultActor()
	if r.Actor != nil {
		actor = r.Actor()
	}
	_, err := r.Audit.Commit(ctx, audit.Record{
		Action: action, Decision: decision, Reason: "PortMirrorAWSReconcile", Message: message,
		Actor: actor,
		Resource: audit.Resource{
			Group: trawlv1alpha1.GroupVersion.Group, Kind: "PortMirror",
			Namespace: mirror.Namespace, Name: mirror.Name, UID: string(mirror.UID),
		},
		ProviderResources: []audit.ProviderResource{{
			Provider:  string(trawlv1alpha1.MirrorProviderAWSVPC),
			AccountID: mirror.Spec.AWS.AccountID, Region: mirror.Spec.AWS.Region,
			Kind: string(mutation.Kind), LogicalKey: mutation.LogicalKey, ID: mutation.ProviderID,
		}},
		StableKey: audit.StableKeyForAutomatic(action, string(mirror.UID),
			fmt.Sprintf("%s/%d/%s/%s", decision, mirror.Generation,
				mutation.LogicalKey, mutation.DesiredFingerprint)),
	})
	return err
}

func (r *PortMirrorReconciler) reportAWS(
	ctx context.Context,
	mirror *trawlv1alpha1.PortMirror,
	observed awsfabric.Observation,
	complete bool,
	message string,
) (ctrl.Result, error) {
	r.projectAWSObservation(mirror, observed)
	status.Set(&mirror.Status.Conditions, status.New(status.TypeMirrorConfigured,
		metav1.ConditionFalse, status.ReasonPending, message, mirror.Generation))
	if complete {
		mirror.Status.Phase = trawlv1alpha1.PortMirrorActive
		mirror.Status.ObservedSources = slices.Clone(mirror.Spec.Sources)
		slices.Sort(mirror.Status.ObservedSources)
		mirror.Status.ObservedTarget = mirror.Spec.Target
		mirror.Status.ObservedDirection = mirror.Spec.Direction
		if mirror.Status.ObservedDirection == "" {
			mirror.Status.ObservedDirection = trawlv1alpha1.MirrorDirectionBoth
		}
		status.Set(&mirror.Status.Conditions, status.New(status.TypeMirrorConfigured,
			metav1.ConditionTrue, status.ReasonMirrorConfigured, message, mirror.Generation))
	} else {
		mirror.Status.Phase = trawlv1alpha1.PortMirrorPending
	}
	if err := r.Status().Update(ctx, mirror); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: mirrorResyncInterval}, nil
}

func (r *PortMirrorReconciler) projectAWSObservation(
	mirror *trawlv1alpha1.PortMirror,
	observed awsfabric.Observation,
) {
	mirror.Status.ObservedGeneration = mirror.Generation
	now := metav1.NewTime(observed.ObservedAt)
	if observed.ObservedAt.IsZero() {
		now = metav1.Now()
	}
	mirror.Status.LastVerifiedTime = &now
	mirror.Status.ProviderIdentity = fmt.Sprintf("aws/%s/%s", observed.Identity.AccountID, observed.Region)
	mirror.Status.ProviderResources = awsProviderResourceStatus(observed)
	mirror.Status.ObservedSources = observedAWSSources(observed)
	mirror.Status.ObservedTarget = observedAWSTarget(observed)
	mirror.Status.ObservedDirection = trawlv1alpha1.MirrorDirection(awsfabric.ObservedDirection(observed))
	status.Set(&mirror.Status.Conditions, status.New(status.TypeProviderReachable,
		metav1.ConditionTrue, status.ReasonAWSProviderReachable,
		"AWS identity and Traffic Mirroring resources were read successfully", mirror.Generation))
}

func observedAWSSources(observed awsfabric.Observation) []string {
	seen := make(map[string]struct{}, len(observed.Sessions))
	for _, session := range observed.Sessions {
		seen[session.SourceID] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for sourceID := range seen {
		out = append(out, sourceID)
	}
	slices.Sort(out)
	return out
}

func observedAWSTarget(observed awsfabric.Observation) string {
	if len(observed.Sessions) == 0 {
		return ""
	}
	target := observed.Sessions[0].TargetID
	for _, session := range observed.Sessions[1:] {
		if session.TargetID != target {
			return ""
		}
	}
	return target
}

func awsProviderResourceStatus(observed awsfabric.Observation) []trawlv1alpha1.ProviderResourceStatus {
	type keyedResource struct {
		base     string
		resource trawlv1alpha1.ProviderResourceStatus
	}
	keyed := make([]keyedResource, 0,
		len(observed.Filters)+len(observed.Rules)+len(observed.Sessions))
	for _, filter := range observed.Filters {
		keyed = append(keyed, keyedResource{base: "filter", resource: trawlv1alpha1.ProviderResourceStatus{
			Kind: trawlv1alpha1.ProviderResourceTrafficMirrorFilter, ID: filter.ID,
		}})
	}
	for _, rule := range observed.Rules {
		direction := "ingress"
		if rule.Direction == awsfabric.DirectionEgress {
			direction = "egress"
		}
		family := "ipv4"
		if rule.IPVersion == 6 {
			family = "ipv6"
		}
		keyed = append(keyed, keyedResource{base: "rule/" + direction + "/" + family,
			resource: trawlv1alpha1.ProviderResourceStatus{
				Kind: trawlv1alpha1.ProviderResourceTrafficMirrorFilterRule, ID: rule.ID,
			}})
	}
	for _, session := range observed.Sessions {
		keyed = append(keyed, keyedResource{base: "session/" + session.SourceID,
			resource: trawlv1alpha1.ProviderResourceStatus{
				Kind: trawlv1alpha1.ProviderResourceTrafficMirrorSession, ID: session.ID,
			}})
	}

	// Provider pagination should not repeat a resource, but a repeated ID is
	// still one observed object. De-duplicate it before constructing a
	// Kubernetes map-list, whose logicalKey must be unique.
	slices.SortFunc(keyed, func(a, b keyedResource) int {
		if order := compareStrings(a.base, b.base); order != 0 {
			return order
		}
		return compareStrings(a.resource.ID, b.resource.ID)
	})
	unique := keyed[:0]
	for _, item := range keyed {
		if len(unique) > 0 {
			previous := unique[len(unique)-1]
			if previous.base == item.base && previous.resource.ID == item.resource.ID {
				continue
			}
		}
		unique = append(unique, item)
	}
	counts := make(map[string]int, len(unique))
	for _, item := range unique {
		counts[item.base]++
	}
	resources := make([]trawlv1alpha1.ProviderResourceStatus, 0, len(unique))
	for _, item := range unique {
		item.resource.LogicalKey = item.base
		if counts[item.base] > 1 {
			// A duplicate logical resource is drift, not desired state. Key it by
			// its observed provider identity so status can truthfully retain both
			// objects without violating the CRD map-list invariant.
			item.resource.LogicalKey = "observed/" + string(item.resource.Kind) + "/" + item.resource.ID
		}
		resources = append(resources, item.resource)
	}
	slices.SortFunc(resources, func(a, b trawlv1alpha1.ProviderResourceStatus) int {
		return compareStrings(a.LogicalKey, b.LogicalKey)
	})
	if len(resources) > maxAWSProviderResourcesInStatus {
		// The CRD and audit record deliberately bound this field. The planner
		// reports an overgrown owned graph as ambiguous; retaining a stable
		// prefix here keeps that failure report itself admissible instead of
		// making status impossible to write.
		resources = resources[:maxAWSProviderResourcesInStatus]
	}
	return resources
}

func compareStrings(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

func (r *PortMirrorReconciler) failAWS(
	ctx context.Context,
	mirror *trawlv1alpha1.PortMirror,
	cause error,
) (ctrl.Result, error) {
	reason := status.ReasonProviderUnavailable
	switch {
	case errors.Is(cause, awsfabric.ErrAccountMismatch):
		reason = status.ReasonIdentityMismatch
	case errors.Is(cause, awsfabric.ErrSourceMissing), errors.Is(cause, awsfabric.ErrTargetMissing):
		reason = status.ReasonDependencyMissing
	case errors.Is(cause, awsfabric.ErrExternalSourceConflict):
		reason = status.ReasonExternalSourceConflict
	case errors.Is(cause, awsfabric.ErrAmbiguousOwnedGraph):
		reason = status.ReasonObservedStateAmbiguous
	case errors.Is(cause, awsfabric.ErrAuthorizationFailed):
		reason = status.ReasonAuthorizationFailed
	case errors.Is(cause, awsfabric.ErrThrottled):
		reason = status.ReasonThrottled
	case errors.Is(cause, awsfabric.ErrEventuallyConsistent):
		reason = status.ReasonEventuallyConsistent
	case errors.Is(cause, awsfabric.ErrProviderRefused):
		reason = status.ReasonProviderRefused
	}
	return r.fail(ctx, mirror, reason, cause)
}

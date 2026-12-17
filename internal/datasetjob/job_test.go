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

package datasetjob_test

import (
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"

	"trawl.cloud/trawl/internal/datasetjob"
)

func TestRenderedPilotHasNoLiveTriggerOrSharedCredentialPath(t *testing.T) {
	t.Parallel()

	job, err := datasetjob.Render(testSpec())
	if err != nil {
		t.Fatal(err)
	}
	pod := job.Spec.Template.Spec
	if pod.AutomountServiceAccountToken == nil || *pod.AutomountServiceAccountToken {
		t.Fatal("dataset pod can receive a Kubernetes API token")
	}
	if pod.HostNetwork || pod.HostPID || pod.HostIPC {
		t.Fatal("offline analysis shares a host namespace")
	}
	if pod.SecurityContext == nil || pod.SecurityContext.FSGroup == nil || *pod.SecurityContext.FSGroup != 65532 {
		t.Fatal("non-root containers cannot write the ephemeral work volume")
	}
	for _, container := range append(append([]corev1.Container{}, pod.InitContainers...), pod.Containers...) {
		if container.SecurityContext == nil || container.SecurityContext.Privileged == nil || *container.SecurityContext.Privileged ||
			!slices.Contains(container.SecurityContext.Capabilities.Drop, corev1.Capability("ALL")) || len(container.SecurityContext.Capabilities.Add) != 0 {
			t.Fatalf("container %q has an unsafe privilege shape", container.Name)
		}
		joined := strings.ToLower(strings.Join(append(container.Args, envString(container)...), " "))
		if strings.Contains(joined, "loki") || strings.Contains(joined, "event-worker") || strings.Contains(joined, "capturepolicy") {
			t.Fatalf("container %q has a live observation path: %s", container.Name, joined)
		}
	}
	fetch := named(pod.InitContainers, "fetch-input")
	archive := named(pod.InitContainers, "archive-input")
	publish := named(pod.Containers, "publish-dataset")
	audit := named(pod.InitContainers, "audit-sidecar")
	for _, name := range []string{"fetch-suricata-content", "fetch-zeek-content"} {
		container := named(pod.InitContainers, name)
		if container == nil || !hasWritableMount(container, "/tmp") {
			t.Fatalf("content init %q has no writable temporary volume", name)
		}
	}
	for _, name := range []string{"fetch-suricata-content", "fetch-zeek-content", "zeek", "plain-zeek", "suricata"} {
		container := named(pod.InitContainers, name)
		command := strings.Join(append(container.Command, container.Args...), " ")
		if !strings.Contains(command, "/work/progress/outcome") || !strings.Contains(command, "/work/progress/audited") {
			t.Fatalf("init container %q can fail without a durable audit outcome", name)
		}
	}
	assertOnlySecret(t, &pod, fetch, "/var/run/trawl/input", "dataset-input-reader")
	assertOnlySecret(t, &pod, archive, "/var/run/trawl/archive", "dataset-archive-writer")
	assertOnlySecret(t, &pod, publish, "/var/run/trawl/output", "dataset-output-writer")
	assertOnlySecret(t, &pod, audit, "/var/run/trawl/audit-client", "dataset-audit-client")
	for _, volume := range pod.Volumes {
		if volume.Name == "work" && volume.EmptyDir == nil {
			t.Fatal("packet work volume is not ephemeral")
		}
		if volume.Secret != nil && strings.Contains(strings.ToLower(volume.Secret.SecretName), "ledger") {
			t.Fatalf("audit ledger credential mounted: %q", volume.Secret.SecretName)
		}
	}
}

func hasWritableMount(container *corev1.Container, path string) bool {
	for _, mount := range container.VolumeMounts {
		if mount.MountPath == path && !mount.ReadOnly {
			return true
		}
	}
	return false
}

func TestReaderWriterAndAuditSecretsMustBeDistinctAndImagesMustBePinned(t *testing.T) {
	t.Parallel()

	spec := testSpec()
	spec.OutputCredentialsSecret = spec.InputCredentialsSecret
	if _, err := datasetjob.Render(spec); err == nil {
		t.Fatal("shared read/write credential accepted")
	}
	spec = testSpec()
	spec.ArchiveCredentialsSecret = spec.InputCredentialsSecret
	if _, err := datasetjob.Render(spec); err == nil {
		t.Fatal("shared staging-reader/archive-writer credential accepted")
	}
	spec = testSpec()
	spec.ZeekImage = "registry/zeek:latest"
	if _, err := datasetjob.Render(spec); err == nil {
		t.Fatal("floating Zeek image accepted")
	}
}

func testSpec() datasetjob.Spec {
	digest := func(name, char string) string { return "registry/" + name + "@sha256:" + strings.Repeat(char, 64) }
	return datasetjob.Spec{
		Namespace: "trawl-system", Name: "ctu-13-pilot", RunID: "pilot-1", CaptureID: "ctu-13-1",
		PcapObjectKey: "ctu-13/1/capture.pcap", PcapSHA256: strings.Repeat("a", 64),
		LabelsObjectKey: "ctu-13/1/labels.binetflow", LabelsSHA256: strings.Repeat("b", 64),
		InputEndpoint: "minio.trawl-system.svc:9000", InputBucket: "dataset-staging", InputCredentialsSecret: "dataset-input-reader",
		ArchiveEndpoint: "account.r2.cloudflarestorage.com", ArchiveBucket: "private-captures", ArchiveCredentialsSecret: "dataset-archive-writer",
		ArchivePcapObjectKey: "stratosphere/ctu-13/1/capture.pcap", ArchiveLabelsObjectKey: "stratosphere/ctu-13/1/labels.binetflow",
		OutputEndpoint: "account.r2.cloudflarestorage.com", OutputBucket: "private-derived", OutputCredentialsSecret: "dataset-output-writer",
		AuditEndpoint: "https://trawl-audit.trawl-system.svc:8443", AuditServerName: "trawl-audit.trawl-system.svc", AuditClientSecret: "dataset-audit-client",
		DatasetImage: digest("dataset-pilot", "c"), ZeekImage: digest("zeek", "d"), SuricataImage: digest("suricata", "e"), ContentImage: digest("content-init", "f"),
		ZeekVersion: "8.0.10", SuricataVersion: "8.0.6",
		SuricataFeedURL: "https://rules.example/emerging.rules.tar.gz", ZeekScriptRepo: "https://github.com/zeek/packages",
	}
}

func named(containers []corev1.Container, name string) *corev1.Container {
	for i := range containers {
		if containers[i].Name == name {
			return &containers[i]
		}
	}
	return nil
}

func assertOnlySecret(t *testing.T, pod *corev1.PodSpec, container *corev1.Container, path, secret string) {
	t.Helper()
	if container == nil {
		t.Fatal("container is absent")
	}
	found := false
	for _, mount := range container.VolumeMounts {
		if mount.MountPath == path {
			found = true
			if !mount.ReadOnly {
				t.Fatalf("secret at %s is writable", path)
			}
			for _, volume := range pod.Volumes {
				if volume.Name == mount.Name && (volume.Secret == nil || volume.Secret.SecretName != secret) {
					t.Fatalf("%s is backed by %q, want secret %q", path, volume.Secret, secret)
				}
			}
		}
		if strings.Contains(mount.MountPath, "/var/run/trawl/") && mount.MountPath != path {
			t.Fatalf("container %q also mounts secret path %q; want only %s from %s", container.Name, mount.MountPath, path, secret)
		}
	}
	if !found {
		t.Fatalf("container %q lacks %s", container.Name, path)
	}
}

func envString(container corev1.Container) []string {
	out := make([]string, 0, len(container.Env))
	for _, variable := range container.Env {
		out = append(out, variable.Name+"="+variable.Value)
	}
	return out
}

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

// Package datasetjob renders the deliberately isolated Job used for offline
// dataset analysis. It is separate from NetworkTap rendering because a replay
// is not a tap: it has no host namespace, Kubernetes token, or route to the
// event worker, and therefore cannot truthfully imply live coverage.
package datasetjob

import (
	"errors"
	"fmt"
	"regexp"
	"slices"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
)

const (
	workVolumeName      = "work"
	contentVolumeName   = "content"
	temporaryVolumeName = "temporary"
	workPath            = "/work"
	contentPath         = "/var/lib/trawl/content"
	// These constants are mount paths, not credential values.
	inputSecretPath   = "/var/run/trawl/input"        //nolint:gosec
	archiveSecretPath = "/var/run/trawl/archive"      //nolint:gosec
	outputSecretPath  = "/var/run/trawl/output"       //nolint:gosec
	auditSecretPath   = "/var/run/trawl/audit-client" //nolint:gosec
	analyzerSuricata  = "Suricata"
)

var (
	digestImage = regexp.MustCompile(`^[^[:space:]@]+@sha256:[0-9a-f]{64}$`)
	sha256Hex   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

const auditedFailureShell = `printf 'failed\n' > /work/progress/outcome
until [ -f /work/progress/audited ]; do sleep 1; done
exit 1`

// Spec contains only immutable pilot inputs. Credentials are Secret names,
// never values, so the rendered object cannot disclose them.
type Spec struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	RunID     string `json:"runID"`
	CaptureID string `json:"captureID"`

	PcapObjectKey   string `json:"pcapObjectKey"`
	PcapSHA256      string `json:"pcapSHA256"`
	LabelsObjectKey string `json:"labelsObjectKey"`
	LabelsSHA256    string `json:"labelsSHA256"`

	InputEndpoint            string `json:"inputEndpoint"`
	InputBucket              string `json:"inputBucket"`
	InputUseTLS              bool   `json:"inputUseTLS"`
	InputCredentialsSecret   string `json:"inputCredentialsSecret"`
	ArchiveEndpoint          string `json:"archiveEndpoint"`
	ArchiveBucket            string `json:"archiveBucket"`
	ArchiveCredentialsSecret string `json:"archiveCredentialsSecret"`
	ArchivePcapObjectKey     string `json:"archivePcapObjectKey"`
	ArchiveLabelsObjectKey   string `json:"archiveLabelsObjectKey"`
	OutputEndpoint           string `json:"outputEndpoint"`
	OutputBucket             string `json:"outputBucket"`
	OutputCredentialsSecret  string `json:"outputCredentialsSecret"`

	AuditEndpoint     string `json:"auditEndpoint"`
	AuditServerName   string `json:"auditServerName"`
	AuditClientSecret string `json:"auditClientSecret"`

	DatasetImage    string `json:"datasetImage"`
	ZeekImage       string `json:"zeekImage"`
	SuricataImage   string `json:"suricataImage"`
	ContentImage    string `json:"contentImage"`
	ZeekVersion     string `json:"zeekVersion"`
	SuricataVersion string `json:"suricataVersion"`

	SuricataFeedURL string `json:"suricataFeedURL"`
	ZeekScriptRepo  string `json:"zeekScriptRepo"`
}

// Render returns a bounded, tokenless Job. Its four credentials are mounted
// into mutually exclusive containers: MinIO read access in fetch-input, pcap
// R2 write/verify access in archive-input, derived R2 write/verify access in
// publish-dataset, and audit mTLS in the audit sidecar. The analyzer containers
// see none of them.
func Render(spec Spec) (*batchv1.Job, error) {
	if err := validate(spec); err != nil {
		return nil, err
	}

	labels := map[string]string{
		"app.kubernetes.io/name":       "trawl",
		"app.kubernetes.io/component":  "dataset-pilot",
		"app.kubernetes.io/managed-by": "trawl",
		"trawl.cloud/dataset-run":      spec.RunID,
		"trawl.cloud/capture-id":       spec.CaptureID,
	}
	pod := corev1.PodSpec{
		AutomountServiceAccountToken: ptr.To(false),
		RestartPolicy:                corev1.RestartPolicyNever,
		SecurityContext: &corev1.PodSecurityContext{
			SeccompProfile:      &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			FSGroup:             ptr.To[int64](65532),
			FSGroupChangePolicy: ptr.To(corev1.FSGroupChangeOnRootMismatch),
		},
		Volumes: []corev1.Volume{
			emptyDir(workVolumeName, "30Gi"),
			emptyDir(contentVolumeName, "2Gi"),
			emptyDir(temporaryVolumeName, "2Gi"),
			secretVolume("input-credentials", spec.InputCredentialsSecret),
			secretVolume("archive-credentials", spec.ArchiveCredentialsSecret),
			secretVolume("output-credentials", spec.OutputCredentialsSecret),
			secretVolume("audit-client", spec.AuditClientSecret),
		},
		InitContainers: []corev1.Container{
			auditSidecar(spec),
			archiveInput(spec),
			fetchInput(spec),
			fetchContent(spec, analyzerSuricata),
			fetchContent(spec, "Zeek"),
			zeek(spec, "zeek"),
			zeek(spec, "plain-zeek"),
			suricata(spec),
		},
		Containers: []corev1.Container{publish(spec)},
	}

	return &batchv1.Job{
		TypeMeta:   metav1.TypeMeta{APIVersion: "batch/v1", Kind: "Job"},
		ObjectMeta: metav1.ObjectMeta{Name: spec.Name, Namespace: spec.Namespace, Labels: labels},
		Spec: batchv1.JobSpec{
			BackoffLimit:          ptr.To[int32](0),
			ActiveDeadlineSeconds: ptr.To[int64](4 * 60 * 60),
			Template:              corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels}, Spec: pod},
		},
	}, nil
}

func validate(spec Spec) error {
	required := map[string]string{
		"namespace": spec.Namespace, "name": spec.Name, "run ID": spec.RunID, "capture ID": spec.CaptureID,
		"pcap object key": spec.PcapObjectKey, "labels object key": spec.LabelsObjectKey,
		"input endpoint": spec.InputEndpoint, "input bucket": spec.InputBucket,
		"archive endpoint": spec.ArchiveEndpoint, "archive bucket": spec.ArchiveBucket,
		"archive pcap object key": spec.ArchivePcapObjectKey, "archive labels object key": spec.ArchiveLabelsObjectKey,
		"output endpoint": spec.OutputEndpoint, "output bucket": spec.OutputBucket,
		"audit endpoint": spec.AuditEndpoint, "audit server name": spec.AuditServerName,
		"Zeek version": spec.ZeekVersion, "Suricata version": spec.SuricataVersion,
		"Suricata feed URL": spec.SuricataFeedURL, "Zeek script repository": spec.ZeekScriptRepo,
	}
	for name, value := range required {
		if value == "" {
			return fmt.Errorf("%s is required", name)
		}
	}
	if !sha256Hex.MatchString(spec.PcapSHA256) || !sha256Hex.MatchString(spec.LabelsSHA256) {
		return errors.New("pcap and labels SHA-256 values must be lowercase hexadecimal")
	}
	secrets := []string{spec.InputCredentialsSecret, spec.ArchiveCredentialsSecret, spec.OutputCredentialsSecret, spec.AuditClientSecret}
	if slices.Contains(secrets, "") {
		return errors.New("all credential Secret names are required")
	}
	for i := range secrets {
		for j := i + 1; j < len(secrets); j++ {
			if secrets[i] == secrets[j] {
				return errors.New("input, archive, output, and audit credentials must use distinct Secrets")
			}
		}
	}
	for name, image := range map[string]string{
		"dataset": spec.DatasetImage, "Zeek": spec.ZeekImage,
		analyzerSuricata: spec.SuricataImage, contentVolumeName: spec.ContentImage,
	} {
		if !digestImage.MatchString(image) {
			return fmt.Errorf("%s image must be pinned by sha256 digest", name)
		}
	}
	return nil
}

func archiveInput(spec Spec) corev1.Container {
	return corev1.Container{
		Name: "archive-input", Image: spec.DatasetImage,
		Args: []string{"archive", "--endpoint=" + spec.ArchiveEndpoint, "--bucket=" + spec.ArchiveBucket,
			"--pcap-key=" + spec.ArchivePcapObjectKey, "--pcap-sha256=" + spec.PcapSHA256,
			"--labels-key=" + spec.ArchiveLabelsObjectKey, "--labels-sha256=" + spec.LabelsSHA256,
			"--credentials-dir=" + archiveSecretPath, "--work-dir=" + workPath, "--progress-dir=" + workPath + "/progress"},
		RestartPolicy: ptr.To(corev1.ContainerRestartPolicyAlways), SecurityContext: restrictedSecurityContext(), Resources: mediumResources(),
		VolumeMounts: []corev1.VolumeMount{{Name: workVolumeName, MountPath: workPath}, {Name: "archive-credentials", MountPath: archiveSecretPath, ReadOnly: true}},
	}
}

func auditSidecar(spec Spec) corev1.Container {
	return corev1.Container{
		Name: "audit-sidecar", Image: spec.DatasetImage,
		Args:          []string{"audit-sidecar", "--endpoint=" + spec.AuditEndpoint, "--server-name=" + spec.AuditServerName, "--run-id=" + spec.RunID, "--capture-id=" + spec.CaptureID, "--progress-dir=" + workPath + "/progress", "--tls-dir=" + auditSecretPath},
		RestartPolicy: ptr.To(corev1.ContainerRestartPolicyAlways), SecurityContext: restrictedSecurityContext(), Resources: smallResources(),
		VolumeMounts: []corev1.VolumeMount{{Name: workVolumeName, MountPath: workPath}, {Name: "audit-client", MountPath: auditSecretPath, ReadOnly: true}},
	}
}

func fetchInput(spec Spec) corev1.Container {
	return corev1.Container{
		Name: "fetch-input", Image: spec.DatasetImage,
		Args:            []string{"fetch", "--endpoint=" + spec.InputEndpoint, "--bucket=" + spec.InputBucket, fmt.Sprintf("--use-tls=%t", spec.InputUseTLS), "--pcap-key=" + spec.PcapObjectKey, "--pcap-sha256=" + spec.PcapSHA256, "--labels-key=" + spec.LabelsObjectKey, "--labels-sha256=" + spec.LabelsSHA256, "--credentials-dir=" + inputSecretPath, "--work-dir=" + workPath, "--progress-dir=" + workPath + "/progress"},
		SecurityContext: restrictedSecurityContext(), Resources: mediumResources(),
		VolumeMounts: []corev1.VolumeMount{{Name: workVolumeName, MountPath: workPath}, {Name: "input-credentials", MountPath: inputSecretPath, ReadOnly: true}},
	}
}

func fetchContent(spec Spec, analyzer string) corev1.Container {
	args := []string{"fetch-upstream", "--analyzer=" + analyzer, "--content-dir=" + contentPath}
	if analyzer == analyzerSuricata {
		args = append(args, "--feed-url="+spec.SuricataFeedURL)
	} else {
		args = append(args, "--script-repo="+spec.ZeekScriptRepo)
	}
	container := corev1.Container{
		Name: "fetch-" + lower(analyzer) + "-content", Image: spec.ContentImage, Args: args,
		SecurityContext: restrictedSecurityContext(), Resources: smallResources(),
		VolumeMounts: []corev1.VolumeMount{
			{Name: contentVolumeName, MountPath: contentPath},
			{Name: temporaryVolumeName, MountPath: "/tmp"},
			{Name: workVolumeName, MountPath: workPath},
		},
	}
	return withAuditedFailure(container, "/usr/local/bin/trawl-content")
}

func zeek(spec Spec, name string) corev1.Container {
	container := corev1.Container{
		Name: name, Image: spec.ZeekImage,
		Command:         []string{"/usr/local/zeek/bin/zeek"},
		Args:            []string{"-C", "-r", workPath + "/capture.pcap", "/usr/local/zeek/share/zeek/site/local.zeek"},
		WorkingDir:      workPath + "/logs/" + name,
		SecurityContext: restrictedSecurityContext(), Resources: analyzerResources(),
		VolumeMounts: []corev1.VolumeMount{{Name: workVolumeName, MountPath: workPath}, {Name: contentVolumeName, MountPath: contentPath, ReadOnly: true}},
	}
	if name == "zeek" {
		// Match the live image's content behavior while retaining an exact plain
		// `zeek -r` control. The shell text is static; no user value enters it.
		container.Command = []string{"/bin/sh", "-ec"}
		container.Args = []string{`set -- -C -r /work/capture.pcap /usr/local/zeek/share/zeek/site/local.zeek
if [ -d /var/lib/trawl/content/Zeek/site ]; then set -- "$@" /var/lib/trawl/content/Zeek/site; fi
if /usr/local/zeek/bin/zeek "$@"; then exit 0; fi
` + auditedFailureShell}
		return container
	}
	return withAuditedFailure(container, "/usr/local/zeek/bin/zeek")
}

func suricata(spec Spec) corev1.Container {
	container := corev1.Container{
		Name: "suricata", Image: spec.SuricataImage,
		Command:         []string{"/usr/bin/suricata"},
		Args:            []string{"-r", workPath + "/capture.pcap", "-c", "/etc/suricata/suricata.yaml", "-l", "/var/log/trawl"},
		SecurityContext: restrictedSecurityContext(), Resources: analyzerResources(),
		VolumeMounts: []corev1.VolumeMount{{Name: workVolumeName, MountPath: workPath}, {Name: workVolumeName, MountPath: "/var/log/trawl", SubPath: "logs"}, {Name: contentVolumeName, MountPath: contentPath, ReadOnly: true}},
	}
	return withAuditedFailure(container, "/usr/bin/suricata")
}

func withAuditedFailure(container corev1.Container, executable string) corev1.Container {
	originalArgs := container.Args
	container.Command = []string{"/bin/sh", "-ec"}
	container.Args = append([]string{
		`if "$@"; then exit 0; fi
` + auditedFailureShell,
		container.Name,
		executable,
	}, originalArgs...)
	return container
}

func publish(spec Spec) corev1.Container {
	return corev1.Container{
		Name: "publish-dataset", Image: spec.DatasetImage,
		Args:            []string{"process", "--run-id=" + spec.RunID, "--capture-id=" + spec.CaptureID, "--pcap-key=" + spec.ArchivePcapObjectKey, "--pcap-sha256=" + spec.PcapSHA256, "--labels-key=" + spec.ArchiveLabelsObjectKey, "--labels-sha256=" + spec.LabelsSHA256, "--output-endpoint=" + spec.OutputEndpoint, "--output-bucket=" + spec.OutputBucket, "--credentials-dir=" + outputSecretPath, "--work-dir=" + workPath, "--content-dir=" + contentPath, "--zeek-image=" + spec.ZeekImage, "--zeek-version=" + spec.ZeekVersion, "--suricata-image=" + spec.SuricataImage, "--suricata-version=" + spec.SuricataVersion, "--progress-dir=" + workPath + "/progress"},
		SecurityContext: restrictedSecurityContext(), Resources: mediumResources(),
		VolumeMounts: []corev1.VolumeMount{{Name: workVolumeName, MountPath: workPath}, {Name: contentVolumeName, MountPath: contentPath, ReadOnly: true}, {Name: "output-credentials", MountPath: outputSecretPath, ReadOnly: true}},
	}
}

func restrictedSecurityContext() *corev1.SecurityContext {
	return &corev1.SecurityContext{
		Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
		Privileged:   ptr.To(false), AllowPrivilegeEscalation: ptr.To(false), ReadOnlyRootFilesystem: ptr.To(true),
		RunAsNonRoot: ptr.To(true), RunAsUser: ptr.To[int64](65532),
		SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
	}
}

func emptyDir(name, size string) corev1.Volume {
	quantity := resource.MustParse(size)
	return corev1.Volume{Name: name, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{SizeLimit: &quantity}}}
}

func secretVolume(name, secret string) corev1.Volume {
	return corev1.Volume{Name: name, VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: secret}}}
}

func smallResources() corev1.ResourceRequirements    { return resources("50m", "64Mi", "500m", "512Mi") }
func mediumResources() corev1.ResourceRequirements   { return resources("100m", "128Mi", "2", "2Gi") }
func analyzerResources() corev1.ResourceRequirements { return resources("250m", "512Mi", "4", "8Gi") }

func resources(requestCPU, requestMemory, limitCPU, limitMemory string) corev1.ResourceRequirements {
	return corev1.ResourceRequirements{
		Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse(requestCPU), corev1.ResourceMemory: resource.MustParse(requestMemory)},
		Limits:   corev1.ResourceList{corev1.ResourceCPU: resource.MustParse(limitCPU), corev1.ResourceMemory: resource.MustParse(limitMemory)},
	}
}

func lower(value string) string {
	if value == analyzerSuricata {
		return "suricata"
	}
	return "zeek"
}

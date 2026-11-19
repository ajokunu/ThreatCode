# ThreatCode Threat Model Report

**Scanned resources:** 1
**Total threats:** 20
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :red_circle: Critical | 1 |
| :orange_circle: High | 6 |
| :yellow_circle: Medium | 10 |
| :blue_circle: Low | 3 |

## Denial Of Service

### :yellow_circle: Container without resource limits

**Severity:** Medium | **Resource:** `kubernetes_deployment.default.insecure-app` | **Source:** rule
**MITRE ATT&CK:** T1499

No CPU or memory limits are set on the container. This can lead to resource exhaustion and denial of service.

> **Mitigation:** Set resource limits \(cpu, memory\) for all containers.

### :yellow_circle: Container without ephemeral storage limits

**Severity:** Medium | **Resource:** `kubernetes_deployment.default.insecure-app` | **Source:** rule
**MITRE ATT&CK:** T1499

No ephemeral storage limits are set on the container. A container can fill the node's disk, causing node failure.

> **Mitigation:** Set ephemeral-storage limits in container resource specifications.

### :blue_circle: Container missing liveness probe

**Severity:** Low | **Resource:** `kubernetes_deployment.default.insecure-app` | **Source:** rule
**MITRE ATT&CK:** T1499

No livenessProbe configured. Kubernetes cannot detect deadlocked containers.

> **Mitigation:** Add a livenessProbe to detect and restart unhealthy containers.

### :blue_circle: Container missing readiness probe

**Severity:** Low | **Resource:** `kubernetes_deployment.default.insecure-app` | **Source:** rule
**MITRE ATT&CK:** T1499

No readinessProbe configured. Traffic may be sent to containers that are not ready.

> **Mitigation:** Add a readinessProbe to prevent traffic to unready containers.

## Elevation Of Privilege

### :red_circle: Container running in privileged mode

**Severity:** Critical | **Resource:** `kubernetes_deployment.default.insecure-app` | **Source:** rule
**MITRE ATT&CK:** T1611

A container is configured with privileged: true, giving it full access to the host. This effectively disables all container isolation.

> **Mitigation:** Remove privileged: true from the container securityContext. Use specific capabilities instead.

### :orange_circle: Container may run as root

**Severity:** High | **Resource:** `kubernetes_deployment.default.insecure-app` | **Source:** rule
**MITRE ATT&CK:** T1611

runAsNonRoot is not set to true, allowing the container to run as root.

> **Mitigation:** Set runAsNonRoot: true in the pod or container securityContext.

### :orange_circle: Dangerous Linux capabilities added

**Severity:** High | **Resource:** `kubernetes_deployment.default.insecure-app` | **Source:** rule
**MITRE ATT&CK:** T1611

The container adds dangerous capabilities like NET_ADMIN or SYS_ADMIN.

> **Mitigation:** Remove dangerous capabilities. Use more specific alternatives.

### :orange_circle: Container allows privilege escalation

**Severity:** High | **Resource:** `kubernetes_deployment.default.insecure-app` | **Source:** rule
**MITRE ATT&CK:** T1068

allowPrivilegeEscalation is not set to false. This allows processes to gain more privileges than the parent.

> **Mitigation:** Set allowPrivilegeEscalation: false in securityContext.

### :orange_circle: hostPath volume mount detected

**Severity:** High | **Resource:** `kubernetes_deployment.default.insecure-app` | **Source:** rule
**MITRE ATT&CK:** T1611

A hostPath volume gives the pod access to host filesystem paths, which can lead to host compromise.

> **Mitigation:** Use PersistentVolumeClaims instead of hostPath volumes.

### :yellow_circle: Pod uses default service account

**Severity:** Medium | **Resource:** `kubernetes_deployment.default.insecure-app` | **Source:** rule
**MITRE ATT&CK:** T1078

The pod uses the default service account. Default service accounts may have overly broad permissions in some cluster configurations.

> **Mitigation:** Create and use a dedicated service account with minimal permissions.

### :yellow_circle: Pod without pod-level security context

**Severity:** Medium | **Resource:** `kubernetes_deployment.default.insecure-app` | **Source:** rule
**MITRE ATT&CK:** T1611

The pod spec does not define a pod-level securityContext. Container-level settings may be inconsistent or missing.

> **Mitigation:** Set a pod-level securityContext with runAsNonRoot and fsGroup.

### :yellow_circle: Container without seccomp profile

**Severity:** Medium | **Resource:** `kubernetes_deployment.default.insecure-app` | **Source:** rule
**MITRE ATT&CK:** T1611

No seccomp profile is configured for the pod or container. System calls are not restricted, expanding the attack surface.

> **Mitigation:** Set seccomp profile to RuntimeDefault or a custom profile.

### :yellow_circle: Service account token auto-mounted

**Severity:** Medium | **Resource:** `kubernetes_deployment.default.insecure-app` | **Source:** rule
**MITRE ATT&CK:** T1528

automountServiceAccountToken is not disabled. Compromised pods can use the token to access the Kubernetes API.

> **Mitigation:** Set automountServiceAccountToken: false unless API access is needed.

### :yellow_circle: Container capabilities not dropped

**Severity:** Medium | **Resource:** `kubernetes_deployment.default.insecure-app` | **Source:** rule
**MITRE ATT&CK:** T1611

The container does not drop ALL Linux capabilities. Unnecessary capabilities increase the attack surface.

> **Mitigation:** Add 'drop: \["ALL"\]' to securityContext.capabilities and only add back specific required capabilities.

## Information Disclosure

### :orange_circle: Pod uses host network namespace

**Severity:** High | **Resource:** `kubernetes_deployment.default.insecure-app` | **Source:** rule
**MITRE ATT&CK:** T1040

hostNetwork: true gives the pod access to the host's network interfaces and can bypass network policies.

> **Mitigation:** Remove hostNetwork: true unless absolutely required.

### :orange_circle: Pod uses host PID namespace

**Severity:** High | **Resource:** `kubernetes_deployment.default.insecure-app` | **Source:** rule
**MITRE ATT&CK:** T1613

hostPID: true lets the pod see and potentially interact with all processes on the host.

> **Mitigation:** Remove hostPID: true.

### :yellow_circle: Container uses hostPort

**Severity:** Medium | **Resource:** `kubernetes_deployment.default.insecure-app` | **Source:** rule
**MITRE ATT&CK:** T1190

A container port is bound to a host port, exposing it directly on the node.

> **Mitigation:** Use Services instead of hostPort for network access.

### :blue_circle: Secret referenced via environment variable

**Severity:** Low | **Resource:** `kubernetes_deployment.default.insecure-app` | **Source:** rule
**MITRE ATT&CK:** T1552.001

Secrets are referenced via env instead of mounted volumes. Env vars are less secure as they may appear in logs and crash dumps.

> **Mitigation:** Mount secrets as files instead of environment variables.

## Tampering

### :yellow_circle: Container root filesystem is writable

**Severity:** Medium | **Resource:** `kubernetes_deployment.default.insecure-app` | **Source:** rule
**MITRE ATT&CK:** T1565.001

readOnlyRootFilesystem is not set to true, allowing writes to the container filesystem. This increases the attack surface.

> **Mitigation:** Set readOnlyRootFilesystem: true in securityContext. Use emptyDir volumes for writable paths.

### :yellow_circle: Container image uses latest tag

**Severity:** Medium | **Resource:** `kubernetes_deployment.default.insecure-app` | **Source:** rule
**MITRE ATT&CK:** T1195.002

A container image uses the 'latest' tag or no tag. This makes deployments non-reproducible.

> **Mitigation:** Pin container images to specific version tags or SHA digests.

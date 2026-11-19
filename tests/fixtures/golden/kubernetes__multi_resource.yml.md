# ThreatCode Threat Model Report

**Scanned resources:** 6
**Total threats:** 20
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :red_circle: Critical | 1 |
| :orange_circle: High | 4 |
| :yellow_circle: Medium | 13 |
| :blue_circle: Low | 2 |

## Denial Of Service

### :yellow_circle: Container without resource limits

**Severity:** Medium | **Resource:** `kubernetes_deployment.test-ns.test-app` | **Source:** rule
**MITRE ATT&CK:** T1499

No CPU or memory limits are set on the container. This can lead to resource exhaustion and denial of service.

> **Mitigation:** Set resource limits \(cpu, memory\) for all containers.

### :yellow_circle: Container without ephemeral storage limits

**Severity:** Medium | **Resource:** `kubernetes_deployment.test-ns.test-app` | **Source:** rule
**MITRE ATT&CK:** T1499

No ephemeral storage limits are set on the container. A container can fill the node's disk, causing node failure.

> **Mitigation:** Set ephemeral-storage limits in container resource specifications.

### :blue_circle: Container missing liveness probe

**Severity:** Low | **Resource:** `kubernetes_deployment.test-ns.test-app` | **Source:** rule
**MITRE ATT&CK:** T1499

No livenessProbe configured. Kubernetes cannot detect deadlocked containers.

> **Mitigation:** Add a livenessProbe to detect and restart unhealthy containers.

### :blue_circle: Container missing readiness probe

**Severity:** Low | **Resource:** `kubernetes_deployment.test-ns.test-app` | **Source:** rule
**MITRE ATT&CK:** T1499

No readinessProbe configured. Traffic may be sent to containers that are not ready.

> **Mitigation:** Add a readinessProbe to prevent traffic to unready containers.

## Elevation Of Privilege

### :red_circle: ClusterRoleBinding to cluster-admin

**Severity:** Critical | **Resource:** `kubernetes_cluster_role_binding.default.test-admin-binding` | **Source:** rule
**MITRE ATT&CK:** T1078

A ClusterRoleBinding grants cluster-admin privileges. This gives full control over all resources in the cluster.

> **Mitigation:** Use more restrictive roles with least-privilege principles.

### :orange_circle: RBAC role with wildcard verbs

**Severity:** High | **Resource:** `kubernetes_cluster_role.default.overly-permissive` | **Source:** rule
**MITRE ATT&CK:** T1078

An RBAC role grants wildcard \(*\) verbs, allowing all actions.

> **Mitigation:** Specify explicit verbs instead of wildcards.

### :orange_circle: RBAC role with wildcard resources

**Severity:** High | **Resource:** `kubernetes_cluster_role.default.overly-permissive` | **Source:** rule
**MITRE ATT&CK:** T1078

An RBAC role grants access to wildcard \(*\) resources.

> **Mitigation:** Specify explicit resources instead of wildcards.

### :orange_circle: Container may run as root

**Severity:** High | **Resource:** `kubernetes_deployment.test-ns.test-app` | **Source:** rule
**MITRE ATT&CK:** T1611

runAsNonRoot is not set to true, allowing the container to run as root.

> **Mitigation:** Set runAsNonRoot: true in the pod or container securityContext.

### :orange_circle: Container allows privilege escalation

**Severity:** High | **Resource:** `kubernetes_deployment.test-ns.test-app` | **Source:** rule
**MITRE ATT&CK:** T1068

allowPrivilegeEscalation is not set to false. This allows processes to gain more privileges than the parent.

> **Mitigation:** Set allowPrivilegeEscalation: false in securityContext.

### :yellow_circle: Namespace without Pod Security Admission labels

**Severity:** Medium | **Resource:** `kubernetes_namespace.default.test-ns` | **Source:** rule
**MITRE ATT&CK:** T1611

The namespace does not have Pod Security Admission labels configured. Without PSA labels, pod security standards are not enforced.

> **Mitigation:** Add Pod Security Admission labels to enforce security standards.

### :yellow_circle: Service account token auto-mounted by default

**Severity:** Medium | **Resource:** `kubernetes_service_account.test-ns.test-sa` | **Source:** rule
**MITRE ATT&CK:** T1528

The service account has automountServiceAccountToken enabled. Compromised pods can use the token to access the Kubernetes API.

> **Mitigation:** Set automountServiceAccountToken to false on service accounts.

### :yellow_circle: Pod uses default service account

**Severity:** Medium | **Resource:** `kubernetes_deployment.test-ns.test-app` | **Source:** rule
**MITRE ATT&CK:** T1078

The pod uses the default service account. Default service accounts may have overly broad permissions in some cluster configurations.

> **Mitigation:** Create and use a dedicated service account with minimal permissions.

### :yellow_circle: Pod without pod-level security context

**Severity:** Medium | **Resource:** `kubernetes_deployment.test-ns.test-app` | **Source:** rule
**MITRE ATT&CK:** T1611

The pod spec does not define a pod-level securityContext. Container-level settings may be inconsistent or missing.

> **Mitigation:** Set a pod-level securityContext with runAsNonRoot and fsGroup.

### :yellow_circle: Service account token auto-mounted

**Severity:** Medium | **Resource:** `kubernetes_deployment.test-ns.test-app` | **Source:** rule
**MITRE ATT&CK:** T1528

automountServiceAccountToken is not disabled. Compromised pods can use the token to access the Kubernetes API.

> **Mitigation:** Set automountServiceAccountToken: false unless API access is needed.

### :yellow_circle: Container capabilities not dropped

**Severity:** Medium | **Resource:** `kubernetes_deployment.test-ns.test-app` | **Source:** rule
**MITRE ATT&CK:** T1611

The container does not drop ALL Linux capabilities. Unnecessary capabilities increase the attack surface.

> **Mitigation:** Add 'drop: \["ALL"\]' to securityContext.capabilities and only add back specific required capabilities.

### :yellow_circle: Container missing securityContext

**Severity:** Medium | **Resource:** `kubernetes_deployment.test-ns.test-app` | **Source:** rule
**MITRE ATT&CK:** T1611

No securityContext is configured for the container. Security defaults may be too permissive.

> **Mitigation:** Add a securityContext with restrictive settings.

## Information Disclosure

### :yellow_circle: No NetworkPolicy defined

**Severity:** Medium | **Resource:** `kubernetes_network_policy.test-ns.allow-all` | **Source:** rule
**MITRE ATT&CK:** T1040

No NetworkPolicy is present. All pod-to-pod traffic is allowed by default.

> **Mitigation:** Define NetworkPolicies to restrict pod-to-pod traffic.

### :yellow_circle: Default-allow egress policy

**Severity:** Medium | **Resource:** `kubernetes_network_policy.test-ns.allow-all` | **Source:** rule
**MITRE ATT&CK:** T1048

No NetworkPolicy restricts egress traffic. Pods can communicate with any external endpoint including command and control servers.

> **Mitigation:** Define egress NetworkPolicies to restrict outbound traffic.

## Tampering

### :yellow_circle: Container root filesystem is writable

**Severity:** Medium | **Resource:** `kubernetes_deployment.test-ns.test-app` | **Source:** rule
**MITRE ATT&CK:** T1565.001

readOnlyRootFilesystem is not set to true, allowing writes to the container filesystem. This increases the attack surface.

> **Mitigation:** Set readOnlyRootFilesystem: true in securityContext. Use emptyDir volumes for writable paths.

### :yellow_circle: Container image uses latest tag

**Severity:** Medium | **Resource:** `kubernetes_deployment.test-ns.test-app` | **Source:** rule
**MITRE ATT&CK:** T1195.002

A container image uses the 'latest' tag or no tag. This makes deployments non-reproducible.

> **Mitigation:** Pin container images to specific version tags or SHA digests.

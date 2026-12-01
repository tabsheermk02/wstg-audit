# Module: Infrastructure, Containers & IaC (`INFRA-IAC` / `WSTG-CONF`)

Load this module when `repo_profile.json` marks `INFRA-IAC` or `WSTG-CONF` as `APPLICABLE`.

## Priority Checks
1. **Dockerfiles:** Flag containers running as `USER root` (or missing non-root `USER`), hardcoded secrets in `ENV`/`ARG`, and unpinned `:latest` base images.
2. **Kubernetes Manifests:** Flag `privileged: true`, `allowPrivilegeEscalation: true`, `hostNetwork: true`, `hostPath` mounts, and overly broad `ClusterRole` / `Role` wildcards (`resources: ["*"]`, `verbs: ["*"]`).
3. **Terraform / Cloud IaC (`.tf`):** Flag public ingress (`0.0.0.0/0` on sensitive ports 22/3389/5432), public S3/GCS buckets (`public-read`), and wildcard IAM policies (`Action = "*"`, `Resource = "*"`).
4. **Ingress & TLS:** Verify reverse proxies strip untrusted internal headers (`X-Forwarded-*`, `x-internal-*`) at the edge.

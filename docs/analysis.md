# Which tools: what agents actually ran

Sources: Claude Code transcripts of host sessions doing Google Cloud work for two consulting
clients over two months, the persistent Claude homes of the sandboxes used for the same work,
the deploy scripts and Terraform of those repos, and, for the shape of the tools, the Copilot
session logs of ~420 sandboxed sessions that go through an earlier Azure / Azure DevOps broker.

## Host sessions

| Kind | Commands (≈ calls) |
|---|---|
| Read | `run services describe/list` (20), `logging read` (13), `run jobs describe` (3), `builds list`, `builds triggers list`, `artifacts docker images/tags list`, `projects describe` (8), `services list`, `secrets list/describe/versions list/get-iam-policy`, `scheduler jobs list`, `iam workload-identity-pools (providers) describe/list`, `iam service-accounts describe` |
| Write | `terraform plan/apply/output/init` (~25, local runs against a GCS backend), `builds submit` (9), `run jobs update/execute` (4), `secrets create` + `add-iam-policy-binding`, `iam service-accounts create` + `keys create`, `auth configure-docker` |
| Plumbing | `auth list`, `auth print-access-token`, `config list/get-value`: the agent checking who it is, which the broker makes unnecessary |

## Sandboxed sessions

The infra sandboxes ran `sh` or Codex with throwaway homes, so they left almost no transcripts.
From the repos instead: `builds submit`, `functions call`, `workflows deploy/run`, `bq` queries,
Cloud Scheduler, GCS, a logging sink, BigQuery datasets and IAM members (Terraform resource
types: `google_cloudfunctions_function`, `google_cloud_scheduler_job`,
`google_bigquery_dataset(_iam_member)`, `google_logging_project_sink`, `google_storage_bucket*`,
`google_secret_manager_secret*`, `google_artifact_registry_repository`, `google_project_service`).

## The Azure broker, for comparison

Azure DevOps REST reads ~1250, pipeline runs ~1130, git fetch/push ~620, pull requests ~600,
Azure reads (resource queries, Resource Graph, Log Analytics, ARM GETs) ~730, Terraform Cloud
runs ~700, ServiceNow ~100. The broad, allow-listed **read** tools carry most of the traffic;
writes are few and narrow. gcp-broker copies that split.

## Resulting tool set

| Need seen | Tool |
|---|---|
| describe/list anything | `gcp_query` (allow-list of read paths) |
| logs | `gcp_logs_read` |
| odd reads | `gcp_rest_get` (no secret payloads, no token endpoints) |
| BigQuery | `bq_query` (one SELECT, byte cap) |
| Terraform | `tf_plan` / `tf_show` / `tf_output`, `tf_apply(plan_id)` with approval |
| build images | `gcp_build_submit` (replaces docker push and `configure-docker`) |
| deploy | `gcp_run_deploy`, `gcp_run_job` |
| data connectors | `gcp_function_call`, `gcp_workflow_run` |
| new secrets | `gcp_secret_create` (empty), `gcp_secret_grant_accessor` |
| SA keys, IAM bindings, enabling APIs, `auth *` | host-only, by a human |

## Not covered yet

- ~150 `gh` calls in the host sessions: a `git_push` to work-branch prefixes and a
  `gh_pr_create`, as the Azure broker does for Azure DevOps, would let boxes drop their GitHub token.
- Workflows *deploy* and Cloud Scheduler changes go through Terraform (`tf_plan` / `tf_apply`).

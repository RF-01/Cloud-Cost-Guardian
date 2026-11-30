# Cloud Cost Guardian

CMPS 297U – Cloud Computing (AUB), team project.

## 1. What it is

Cloud Cost Guardian is a serverless FinOps tool for one AWS account. Every few hours it scans every enabled
region for idle EC2 instances, unattached EBS volumes, unused Elastic IPs and untagged resources, estimates what
they cost, finds their owners and emails them. Each wasteful instance or volume gets a warning timeline (a Step
Functions workflow); only reversible actions are ever automated (stop an instance, snapshot then delete a volume),
always after a final warning. A dashboard on EC2, behind CloudFront, shows waste, savings and the real bill, with an
"Ask about my costs" box powered by Amazon Bedrock.

The code is split into four lanes, one folder each:

| Lane | Folder | Covers |
|---|---|---|
| A: Lifecycle engine | `engine/` | Step Functions timelines (EC2, EBS), remediation Lambda, action Lambda (protect / postpone / restore links), workflow alarms |
| B: Scanner | `scanner/` | Multi-region detection, metrics and classification, price table and cost estimates, tag copying, CloudTrail creator lookup |
| C: Platform and delivery | `platform/` | DynamoDB, SNS, DLQ, API Gateway, VPC, Notify Lambda (SES emails, link tokens), budgets, schedules, CloudFront, IAM review tool |
| D: Data and dashboard | `dashboard/` | Daily cost (Cost Explorer), daily summary, weekly digest with Bedrock summary, dashboard web app |

## 2. Architecture

```mermaid
flowchart LR
  sched["EventBridge Scheduler"] --> scanner["Scanner Lambda<br/>(all enabled regions)"]
  sched --> dcost["daily-cost Lambda"]
  sched --> dsum["daily-summary Lambda"]
  sched --> digest["digest Lambda"]

  scanner -->|"describe, metrics"| aws["EC2 / EBS / Elastic IPs<br/>CloudWatch, CloudTrail"]
  scanner --> ddb[("DynamoDB<br/>findings, audit, tokens, summaries,<br/>bill history, budget alerts, counters")]
  scanner -->|"start / stop"| sfn["Step Functions<br/>EC2 and EBS timelines"]
  scanner -->|"notices"| notify["Notify Lambda"]

  sfn --> notify
  sfn --> remed["Remediation Lambda<br/>stop / snapshot + delete"]
  sfn --> ddb
  remed --> ddb
  notify --> ses["Amazon SES"] --> owners(["Owners' inboxes"])
  notify --> ddb

  owners -->|"action link"| apigw["API Gateway"] --> action["Action Lambda<br/>protect / postpone / restore"]
  action --> ddb
  action -->|"restart / stop"| sfn
  action --> notify

  dcost --> ce["Cost Explorer"]
  dcost --> ddb
  dsum --> ddb
  digest --> bedrock["Amazon Bedrock"]
  digest --> notify

  budgets["AWS Budgets"] --> sns["SNS team topic"]
  alarms["CloudWatch alarms<br/>DLQ, workflows, scanner errors"] --> sns
  sns --> team(["Team email"])
  sns --> bsub["Budget subscriber Lambda"] --> ddb

  browser(["Browser"]) -->|"HTTPS"| cf["CloudFront<br/>basic-auth function<br/>+ secret origin header"]
  cf -->|"HTTP, only from CloudFront"| web["Dashboard on EC2 t3.micro<br/>(own VPC)"]
  web --> ddb
  web -->|"Ask box"| bedrock

  users(["Team IAM users"]) --> guard["IAM launch guardrails<br/>required tags, t3.micro / t3.small"]
```

Every Lambda runs Python 3.12. Failed asynchronous invocations go to an SQS dead-letter queue, which has an alarm.

## 3. AWS services

| Service | Used for | Why |
|---|---|---|
| Lambda | Scanner, remediation, action, notify, daily cost, daily summary, digest, budget subscriber | Runs a few minutes every few hours: almost free, no server |
| EventBridge Scheduler | The four schedules (scan, daily cost, daily summary, digest) | Managed cron with retries and a DLQ |
| Step Functions | One warning timeline per idle instance or unattached volume | Long waits, re-checks and failure handling without polling timestamps |
| DynamoDB | Findings, audit log, tokens, summaries, bill history, budget alerts, counters | Serverless, free at our size; Guardian-specific savings exist nowhere else |
| CloudWatch | Idle metrics, Lambda logs, alarms | Free basic metrics; Trusted Advisor's cost checks need a paid plan |
| CloudTrail (event history) | Who created an untagged resource | Free lookup, no extra trail needed |
| SES | Personal emails to owners with action links | Direct, templated emails per recipient |
| SNS | Team alerts (budgets, alarms) | Simple fan-out to the team address and the budget subscriber |
| SQS | Dead-letter queue | Failed invocations are kept and alarmed on |
| API Gateway (HTTP API) | Email action links | HTTPS endpoint for the action Lambda |
| AWS Budgets | Account and per-project spending limits | Real actual and forecast alerts instead of our own estimates |
| Cost Explorer | Real daily bill history | The real bill, not an estimate |
| Amazon Bedrock | Weekly digest summary, dashboard Ask box | Plain-language explanations |
| EC2 | Dashboard server (t3.micro) | Always-on, interactive app; meets the course's EC2 requirement |
| VPC | Own network for the dashboard | Every network setting explicit in code |
| CloudFront + CloudFront Function | HTTPS and the team password in front of the dashboard | No certificate or IP allowlist to manage on the instance |
| S3, SSM Parameter Store | Dashboard code bundle; origin secret for the instance | No secrets in user data or in Git |
| IAM | Least-privilege role per component, protect denies, launch guardrails | Safety enforced by AWS, not only by code; SCPs would need a second account |
| Terraform | Everything above | One `apply` / `destroy`; console only for the steps in `docs/manual-setup.md` |

## 4. Repository layout

| Path | Contents |
|---|---|
| `bootstrap/` | Terraform state bucket and a first account budget alert (applied once; its own state stays local) |
| `infra/shared/` | Account-wide Terraform: team IAM users and group, launch guardrails, SES identities, cost allocation tags |
| `infra/stack/` | Root config that deploys one full copy of the Guardian (a personal stack or the team stack) |
| `common/` | Python shared by several Lambdas (timeline helpers, audit, idle rules) |
| `engine/`, `scanner/`, `platform/`, `dashboard/` | The four lanes: `src/` (Lambda code), `terraform/` (module), `tests/` (pytest); scanner, platform and dashboard also have `tools/` |
| `docs/` | Design document, IAM review, manual setup steps |
| `CONTRACT.md` | Shared data formats between the lanes: tables, statuses, event payloads, names, module order |

## 5. Deploy from scratch

**Prerequisites**

- Terraform `>= 1.10` (AWS provider `~> 6.0`, archive `~> 2.0`; see `infra/stack/versions.tf`).
- Python 3.12 (for the tests and tools).
- AWS CLI with a profile for your own IAM user (default profile name `guardian`; never root).
- The one-time console steps in `docs/manual-setup.md` (SES identities verified by clicking the email, Cost
  Explorer turned on, the SNS subscription confirmed).

**1. Bootstrap (state bucket, once per account)**

```sh
cd bootstrap
terraform init
terraform apply -var="owner_email=<your email>"
```

This creates the state bucket `cost-guardian-tfstate-<account-id>` (and an account budget alert).

**2. Account-wide resources (once per account)**

Review the defaults in `infra/shared/variables.tf` (`team_members`, `owner_email`, `sender_email`, `team_email`,
`guardrail_allowed_instance_types`) and override them if needed, then:

```sh
cd infra/shared
terraform init -backend-config="bucket=cost-guardian-tfstate-<account-id>" -backend-config="profile=guardian"
terraform plan
terraform apply
```

**3. A Guardian stack (one per person, or the team stack)**

```sh
cd infra/stack
cp terraform.tfvars.example terraform.tfvars   # then fill it in; it is ignored by Git
terraform init -backend-config="bucket=cost-guardian-tfstate-<account-id>" -backend-config="key=stacks/<name_prefix>/terraform.tfstate" -backend-config="profile=guardian"
terraform plan
terraform apply
terraform output dashboard_url
```

Variables in `terraform.tfvars` (descriptions in `infra/stack/variables.tf`): `name_prefix` (e.g. `cg-<name>-`,
starts every resource name), `owner_email`, `aws_profile`, `team_stack`, `dry_run`, `team_email` and `sender_email`
(both verified in SES), `scan_regions` (`all` or a list), `origin_secret` and `dashboard_password` (random, at least
16 characters each), `timeline_waits`, `detection_window_minutes`, `eip_stopped_threshold_hours`,
`postpone_seconds`, `schedules_enabled`, `budgets_enabled`, `account_budget_usd`, `project_budgets`. Optional:
`dashboard_username`, `bedrock_model_id`, `bedrock_daily_cap`, `bedrock_max_tokens`, `bedrock_max_question_chars`,
`rate_limit_per_minute`.

What the main switches do:

- `team_stack = false` (personal stack): the **dev scope** is on. The stack only acts on, or emails about, resources
  tagged `guardian:dev-scope=<name_prefix>`, so one person's scanner never touches another person's resources.
  `team_stack = true` is for the one shared team stack (no dev scope).
- `dry_run = true` (default): stop / snapshot / delete are logged, not executed. Terraform refuses
  `dry_run = false` unless `team_stack = true`.
- `schedules_enabled = false`: the four schedules exist but are disabled; run the Lambdas by hand (section 7).
- `budgets_enabled = false`: this stack creates no AWS Budgets (budgets are account-wide, so personal stacks
  usually turn them off to avoid duplicate alerts).

Measured on a fresh personal stack (November 30, 2026): plan **96 resources**, apply **about 4 minutes**, the
dashboard answering through CloudFront within **about 10 minutes** (the first boot installs packages), destroy
**about 4.5 minutes**.

## 6. Tests

From the repo root, in a virtual environment with the dev packages (no AWS access needed; AWS is mocked with moto):

```sh
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements-dev.txt -r dashboard/web/requirements.txt   # Linux/macOS: .venv/bin/python
.venv/Scripts/python -m pytest engine/tests
.venv/Scripts/python -m pytest scanner/tests
.venv/Scripts/python -m pytest platform/tests
.venv/Scripts/python -m pytest dashboard/tests
```

- `terraform validate` in `infra/shared` and `infra/stack` after `terraform init`.
- Launch guardrails (PowerShell, every call uses `--dry-run`, nothing is created):
  `powershell -File infra\shared\tests\guardrail-dryrun.ps1 -Expect after`
- IAM review of every Guardian role (read-only; writes a Markdown report):
  `python platform/tools/iam_review.py --prefix <name_prefix> --account <account-id> --dev-scope <name_prefix> --out <report.md>`
  (other flags: `--profile`, `--region`, `--bedrock-model-id`, `--no-simulate`; `--dev-scope` is empty for the
  team stack). Results are written up in `docs/iam-review.md`.

## 7. Operating

Schedules (module `platform/terraform/schedules`, all UTC; each sends `{"source":"schedule","job":"<job>"}`):

| Schedule | When | Lambda |
|---|---|---|
| `scan` | every 3 hours at :07 | `<name_prefix>scanner` |
| `daily-cost` | 05:20 daily | `<name_prefix>daily-cost` |
| `daily-summary` | 23:40 daily | `<name_prefix>daily-summary` |
| `digest` | Monday 06:30 | `<name_prefix>digest` |

Manual scan (Git Bash; the payload goes in a file, with no retries and a read timeout above the 5-minute Lambda
timeout):

```sh
echo '{"source":"schedule","job":"scan"}' > scan.json
AWS_MAX_ATTEMPTS=1 aws lambda invoke --function-name <name_prefix>scanner \
  --payload fileb://scan.json --cli-read-timeout 320 --profile guardian --region us-west-2 out.json
```

The other jobs are run the same way with their own `job` value and function name.

Logs:

- Each Lambda logs one JSON line per important event to CloudWatch log group `/aws/lambda/<name_prefix><function>`
  (`scanner`, `remediation`, `action`, `notify`, `daily-cost`, `daily-summary`, `digest`, `budget-subscriber`).
- Dashboard: connect with EC2 Instance Connect (`terraform output dashboard_instance_id`), then
  `sudo journalctl -u guardian-dashboard`.

## 8. Safety

- **Dry run** by default (`DRY_RUN=true`): actions are logged only. It can be turned off only in the team stack.
- **Dev scope** (`guardian:dev-scope`): personal stacks act only on their own tagged test resources, enforced in IAM
  for the scanner, remediation and action roles as well as in code.
- **Protect tag** `guardian:protect=true`: such resources are reported only. `ec2:StopInstances` and
  `ec2:DeleteVolume` on them are also denied in IAM, so even a bug cannot stop or delete them.
- **Never irreversible:** no Guardian role has `ec2:DeleteSnapshot` or `ec2:ReleaseAddress`; Elastic IPs are only reported.
- **Final warning, then re-check:** the final warning is always sent before a stop or delete, and the resource is
  checked again right before acting.
- **Snapshot before delete:** a volume is deleted only after a completed Guardian snapshot of it exists; the email
  has a **restore** link that recreates the volume from that snapshot.
- **Action links:** opening a link (GET) never changes anything; the confirm button (POST) acts once. Tokens are
  hashed, single-use and expire.
- **Dashboard:** team password checked at CloudFront; the server refuses requests without the secret origin header;
  its security group accepts web traffic only from CloudFront (SSH only through EC2 Instance Connect); rate limit
  60 requests per minute per visitor; the Ask box has a daily cap for the whole dashboard.

## 9. Team rules

- Everyone works on `main`; `git pull --rebase origin main` before starting and before every push.
- Each lane edits only its own folder; shared files (`common/`, `infra/`, `CONTRACT.md`) change only by agreement.
- No secrets, state or build output in Git (`.gitignore` covers `*.tfvars`, `*.tfstate`, `build/`, `.env`).
- Ask the team before `terraform apply`, `terraform destroy`, or anything that stops, deletes or changes AWS resources.

## 10. Teardown

First `terraform destroy` in `infra/stack` (once per stack), then in `infra/shared`. Destroy `bootstrap/` last,
and only if the state bucket should go too: its bucket has `prevent_destroy = true`, so remove that line and empty
the (versioned) bucket first, then run `terraform destroy -var="owner_email=<your email>"` in `bootstrap/`.

Snapshots created by the Guardian are **left on purpose** (the Guardian never deletes snapshots); delete them by
hand if they are no longer needed.

## 11. More documentation

- `docs/design.md` — full design (behaviour, decisions, costs)
- `CONTRACT.md` — shared data formats and interfaces between the lanes
- `docs/iam-review.md` — IAM review of every Guardian role
- `docs/manual-setup.md` — the few one-time console steps
- `dashboard/web/README.md` — dashboard web app: running locally, settings, routes

## 12. What is in this submission

The ZIP holds the tracked repository files only: no secrets, Terraform state, plans or build output. Secrets
(dashboard password, origin secret) live in an uncommitted `infra/stack/terraform.tfvars`, created from
`infra/stack/terraform.tfvars.example`.

The ZIP is built with `bash platform/tools/make_submission.sh` (Git Bash works). It refuses a dirty working tree,
checks every file of `HEAD` for forbidden paths (tfvars, state, plans, build output, keys) and for anything that
looks like an access key, and only then writes `build/cost-guardian-<short sha>.zip` with `git archive`.
`--check` runs the checks only.

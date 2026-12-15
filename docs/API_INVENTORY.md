# API inventory

Every deploy, Preflight builds an inventory of the target's API routes, labels each one, and diffs it
against the last deploy's inventory. The code is in `preflight/inventory/` and the policy is in
`preflight/inventory/inventory.yaml`. The policy is hash-checked with the other decision files, so
editing it mid-run trips the kill switch.

## Inputs

All inputs except the API map are optional. Each one is untrusted, size-capped and validated.

| Input | Config key | Gives |
|---|---|---|
| Route registry (router dump the deploy publishes) | `inputs.routes` | whether a route is deployed |
| Access logs, 90 days, JSONL | `inputs.logs_90d` | traffic per route, last request |
| Log export manifest (`from`, `to`, `sampling_rate`) | `inputs.telemetry` | which time the logs cover |
| HAR, JS bundle and logs (the API map recon builds) | always | observed routes |
| OpenAPI (JSON or YAML) | `inputs.openapi` | documented routes |
| Source snapshot of the deployed app (file or folder) | `inputs.source_snapshot` | changed handlers, read with `ast` |

OpenAPI is not required. Without it, the routes the front-end bundle calls and the recorded journeys
use stand in as the documentation. The inventory records this as `documentation.source:
client_surface`. Source code is parsed, never imported or run.

## Labels

| Label | Meaning |
|---|---|
| `documented_active` | documented, with traffic in the observation window |
| `shadow` | deployed or observed, but missing from the documentation |
| `zombie` | documented and deployed, no traffic in the window, and the telemetry for the window is complete |
| `candidate_zombie` | documented and quiet, but the telemetry is only partial, or no registry confirms it is deployed |
| `unknown` | documented and quiet, but the telemetry is insufficient, or the registry says it is not deployed (stale docs) |

Activity is reported separately: `active` (traffic in the window), `inactive` (no traffic, complete
telemetry) or `unknown`.

Routes that are not API surface (`/`, `/static/`, `/_*` harness routes) are listed under `excluded` with
the policy reason and never labelled.

## When telemetry counts as complete

A route is never called a zombie just because the scanner saw no traffic. The logs count as complete
for the 30-day window only when all of these hold:

- An export manifest declares the time the logs cover, and that covers the whole window.
- At least 95% of the days in the window have log rows, with no gap longer than 2 days.
- The logs are not sampled (sampling rate 1.0).
- At most 1% of rows are unreadable or fall outside the declared export. Those rows are never counted
  as traffic.

Below 50% day coverage, or with no logs at all, the telemetry is `insufficient`. Anything else short of
complete is `partial`. All thresholds are in `inventory.yaml`.

## Deployment diff and priority

The inventory of the last deploy (`out/inventory.json`) is the baseline. A route is:

- `new` if the last inventory did not have it;
- `removed` if it is gone, or the registry no longer lists a route that was deployed;
- `changed` if its parameters or router name changed, or its handler code changed (the AST
  fingerprint ignores comments and formatting).

Checks on new or changed routes run first. All the other checks still run after them, both on the first
round and in the post-fix sweep.

## Shadow and zombie report

`out/inventory_report.json` and `out/inventory_report.md` cover every `shadow`, `zombie` and
`candidate_zombie` route. Each entry has:

- the last request seen and the traffic volume;
- the observation window and how complete the logs are;
- reachability and authentication;
- sensitive fields;
- current against previous version;
- owner;
- a recommendation.

Every fact is marked:

- `confirmed`: observed in a log row, an anonymous probe, an OPTIONS answer, a response body or the
  route registry;
- `inferred`: derived, for example the owner from a path rule in `triage/ownership.yaml`, or auth from
  a header in a recorded journey;
- `unknown`: not tested. Unknown is never shown as safe.

Probe evidence carried from an earlier deploy says which version it came from (`probes from v1.0.0`).

Sensitive fields use the same list as the checks (`execution/sensitive_fields.yaml`). Only field names
are kept, never values.

The recommendation (`decommission`, `restrict` or `update`, with an urgency and a reason) comes from the
`recommendations` rules in `inventory.yaml`. The first match wins:

- a zombie that answers anonymously or returns sensitive fields: decommission, high;
- any other zombie: decommission, medium;
- a candidate zombie: restrict, medium;
- a shadow route that answers anonymously or returns sensitive fields: restrict, high;
- any other shadow route: update (document it, review auth), medium.

The report checks each zombie again. If the telemetry is not complete, the registry does not confirm the
deployment, there was traffic in the window, or the route is not documented, it reports
`candidate_zombie` and names what is missing, whatever the inventory file said.

On the demo target (2026-12-15):

| Route | Label | Recommendation |
|---|---|---|
| v0 legacy route | zombie | decommission, high: it answers without a login |
| debug route | shadow | restrict, high: an anonymous GET returned `deploy_token`, `jwt_secret` and `supplier_webhook_key` |
| webhook | shadow | update, medium: a POST is never probed, so its auth stays unknown |

## Inferred OpenAPI

`out/openapi.json` is generated from discovery, with no spec as input, and is rewritten whenever the
knowledge graph changes.

`info.x-preflight` says it is generated and not published, and `info.version` is
`inferred-<deploy version>`.

Every operation, parameter, request field and response has `x-preflight-evidence` (`confirmed` or
`inferred`) and `x-preflight-basis`:

- An operation is confirmed when it was seen in a journey, the logs, the registry, a crawl or a probe.
  One named only in the front-end bundle is inferred.
- Query parameters and body fields seen with a value in a recorded journey are confirmed. Ones named
  only in the bundle are inferred.
- Path parameter names are chosen by recon and are marked as such.
- Types are always inferred. Only names and guessed types are written, never values.
- Auth is `confirmed` from an anonymous probe, `inferred` from a recorded `Authorization` header, and
  otherwise left out.
- Harness routes, and routes that only the published documentation names, are left out.

## The record

`out/inventory.json` holds:

- the SHA-256 of every input and of the policy;
- the documentation source;
- the registry version;
- the full telemetry assessment, with its problems;
- per route: the label, the reason, activity, deployment, window hits, total hits, last request,
  sources and change;
- the diff, and a history of the last 20 deploys.

Each build also adds an `inventory` event, with the file's hash, to the audit chain.

## Limits

- Completeness is judged from row timestamps and the manifest. A collector that silently drops one
  route's traffic while other routes still log is not detected.
- The AST reader understands FastAPI and Flask-style decorators and router prefixes set with literal
  strings. Routes built dynamically are not seen.
- Log export age is not checked against the wall clock, because the synthetic data has a fixed date.

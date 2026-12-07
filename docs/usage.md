# Command Reference

## Synopsis

```
falcon <command> <subcommand> [flags]
```

## Commands

| Command | Description |
|---------|-------------|
| `falcon auth` | Authenticate with the CrowdStrike Falcon API |
| `falcon hosts` | Query and manage hosts (devices) |
| `falcon detections` | Query and inspect detections (alerts) |
| `falcon intel` | Query CrowdStrike threat intelligence |
| `falcon ioc` | Query and manage custom indicators of compromise (IOCs) |
| `falcon spotlight` | Query Falcon Spotlight vulnerabilities |
| `falcon rtr` | Real Time Response (read-only triage) |
| `falcon netscan` | Manage Network Vulnerability Assessment (NVA) resources |
| `falcon fcs` | Manage Falcon Cloud Security resources |
| `falcon aidr` | AI Detection and Response, formerly Guardian (read-only) |
| `falcon aspm` | Application Security Posture Management (read-only) |
| `falcon code-security` | Code Security SCM integration and inventory (read-only) |
| `falcon cases` | Falcon case management (list/get read; create/update/comment/assign/evidence gated) |
| `falcon version` | Display the CLI version |

## Authentication (`auth`)

| Subcommand | Description |
|------------|-------------|
| `auth config [profile]` | Configure API credentials (aliases: `login`, `init`) |

## Hosts (`hosts`)

| Subcommand | Description | Scope |
|------------|-------------|-------|
| `hosts list` | List hosts | Hosts: Read |
| `hosts get` | Get host details | Hosts: Read |
| `hosts contain` | Network-contain hosts | Hosts: Write |
| `hosts lift-containment` | Lift network containment | Hosts: Write |
| `hosts hide` | Hide hosts | Hosts: Write |
| `hosts unhide` | Unhide hosts | Hosts: Write |

## Detections (`detections`)

| Subcommand | Description | Scope |
|------------|-------------|-------|
| `detections list` | List detections (alerts) | Alerts: Read |
| `detections get` | Get detection details | Alerts: Read |
| `detections aggregate` | Aggregate detections | Alerts: Read |

## Threat Intelligence (`intel`)

| Subcommand | Description |
|------------|-------------|
| `intel actors list` | List intel actors (adversaries) |
| `intel indicators list` | List intelligence indicators |
| `intel reports list` | List intelligence reports |

Scopes: Actors (Falcon Intelligence): Read; Indicators: Read; Reports: Read.

## Custom IOCs (`ioc`)

| Subcommand | Description | Scope |
|------------|-------------|-------|
| `ioc list` | List custom IOCs | IOC Manager: Read |
| `ioc get` | Get an IOC | IOC Manager: Read |
| `ioc create` | Create a custom IOC | IOC Manager: Write |
| `ioc delete` | Delete a custom IOC | IOC Manager: Write |

## Spotlight (`spotlight`)

| Subcommand | Description | Scope |
|------------|-------------|-------|
| `spotlight vulnerabilities list` | List Spotlight vulnerabilities | Vulnerabilities (Spotlight): Read |

`spotlight vulnerabilities list` **requires** a `--filter` — the Spotlight API does
not allow listing all vulnerabilities unscoped (e.g. `--filter "status:'open'"`).

## Real Time Response (`rtr`)

| Subcommand | Description | Scope |
|------------|-------------|-------|
| `rtr sessions list` | List RTR session IDs | Real Time Response: Read |

Without the Real Time Response scope, `rtr sessions list` returns
`403 scope not permitted`.

## Network Vulnerability Assessment (`netscan`)

| Subcommand | Actions | Scope |
|------------|---------|-------|
| `netscan networks` | `list` `get` `create` `update` `delete` | Network scanning: Read / Write |
| `netscan scans` | `list` `get` `create` `update` `delete` | Network scanning: Read / Write |
| `netscan zones` | `list` `get` `create` `update` `delete` | Network scanning: Read / Write |
| `netscan templates` | `list` `get` `create` `update` `delete` | Network scanning: Read / Write |
| `netscan scanners` | `list` `get` | Network scanning: Read |
| `netscan scan-runs` | `list` `get` | Network scanning: Read |

## Falcon Cloud Security (`fcs`)

| Subcommand | Description |
|------------|-------------|
| `fcs assets list` | List cloud assets |
| `fcs risks list` | List cloud security risks |
| `fcs iom list` | List Indicators of Misconfiguration |
| `fcs vulnerabilities list` | List vulnerabilities |
| `fcs iac list` | List IaC scan results |
| `fcs image-assessment list` | List container image assessments |
| `fcs compliance frameworks` / `fcs compliance rules` | List compliance frameworks / rules |
| `fcs kubernetes clusters` / `containers` / `detections` / `images` | View Kubernetes resources |
| `fcs groups list\|create\|update\|delete` | Manage cloud groups |
| `fcs suppression list\|create\|delete` | Manage suppression rules |
| `fcs policies ...` | Manage cloud security policies |
| `fcs registration ...` | Cloud account registration |
| `fcs cloud-groups list\|get\|create\|update\|delete` | Manage cloud groups (full CRUD with selectors) |
| `fcs doctor` | Check which command groups your API scopes allow (FCS, ASPM, Code Security, Cases) |

## AI Detection and Response (`aidr`, alias `guardian`)

CrowdStrike is renaming Guardian to AIDR. All commands are read-only and need
the "Aidr Events: Read" scope. They show the AI coding agents on your hosts.

`--time-range` is a look-back window such as `24h` or `7d`. It is not FQL.
Most commands allow up to 90d. Commands marked LogScale allow up to 7d and
default to 2h. Every command takes `--limit`, `--offset`, `--output`,
`--columns` and `--grep`. `list` commands that return IDs fetch the detail for
you. Use `--output json` to see every field.

| Subcommand | Description |
|------------|-------------|
| `aidr agents list / get --ids / aggregate` | Agents, and counts by product |
| `aidr installations list / get --ids` | Agent installations |
| `aidr os-users list / get --aid --username` | OS users who run agents |
| `aidr sessions list / get --ids / aggregate / activity --ids` | Sessions |
| `aidr sessions process-tree / file-events / network-events --id <session>` | What one session did |
| `aidr sessions classified-file-access --id <pid:aid:process>` | Classified file access by one process |
| `aidr executions list / get --id <session>` | Executions with model and tokens (LogScale) |
| `aidr detections list / aggregate` | AIDR detections, and max score per agent |
| `aidr tools list / get --ids / aggregate` | Tool inventory |
| `aidr tool-usage list / aggregate` | Tool invocations (LogScale) |
| `aidr skills list / get --ids / aggregate` | Skill inventory |
| `aidr skill-usage list / aggregate` | Skill invocations (LogScale) |
| `aidr models list / get --ids` | AI model names |
| `aidr mcp-servers list` | MCP server names |
| `aidr prompts list` | Prompts (LogScale) |

AIDR alerts also show in the normal detections list:
`falcon detections list --filter "product:'aidr'"`.

## Application Security Posture Management (`aspm`)

| Subcommand | Description | Scope |
|------------|-------------|-------|
| `aspm applications list` | ASPM applications with their gCRNs and vulnerability counts | Cloud Security API Assets: Read |
| `aspm findings list --type <t> --gcrn <gcrn>` | Application-security findings for one application | Cloud Security API Assets: Read |
| `aspm findings summary` | Vulnerability counts across all applications, by severity | Cloud Security API Assets: Read |
| `aspm integrations list` | Configured ASPM integrations | ASPM Read-Only: Read |
| `aspm integration-types list` | Available integration types and their IDs | ASPM Admin: Read |
| `aspm services violation-types` | Violation categories and types | ASPM Read-Only: Read |
| `aspm tags list` | ASPM tags and how many services use each | ASPM Read-Only: Read |

`aspm findings list` **requires** `--type` (e.g. `vulnerabilities`, `packages`,
`datastore_access`) and `--gcrn` (or `--crn`): findings are scoped to one
application and the API rejects an unscoped list.

ASPM has no route that lists applications. `aspm applications list` reads them
from the Cloud Security asset inventory (`service:'ASPM'`). The gCRN it shows
is the value to pass to `--gcrn`. `aspm findings summary` adds up the counts
ASPM keeps on each application. It reads at most `--max-apps` applications
(default 500), two API calls per 100 applications.

## Code Security (`code-security`, alias `codesec`)

| Subcommand | Description | Scope |
|------------|-------------|-------|
| `code-security connections list [--provider <p>]` | SCM connections | Code Security Scm Integration: Read |
| `code-security connections get --uuid <uuid>` | One SCM connection | Code Security Scm Integration: Read |
| `code-security repositories list` | Repositories discovered through connections (`--filter`, `--sort name.asc`, `--limit`, `--offset`) | Code Security Scm Inventory: Read |
| `code-security repositories branches --repository-id <id>` | Branches of one repository | Code Security Scm Inventory: Read |
| `code-security repositories aggregate --field <f>` | Distinct values of a repository field, with counts | Code Security Scm Inventory: Read |
| `code-security exclusions list --connection-id <uuid>` | Scan exclusion rules of a connection | Code Security Scm Integration: Read |
| `code-security branch-configs get --connection-id <uuid> [--repository-ids <ids>]` | Which branches are scanned; inherited configs marked `source=inherited` | Code Security Scm Integration: Read |
| `code-security pull-jobs get --id <id>` | Status of one repository pull job | Code Security Scm Inventory: Read |

These commands are read-only. gofalcon types the SCM responses as untyped
objects, so table columns are taken from the fields the API returns (common ones
like `id` and `name` first, up to seven). Use `--output json` for full records, or
`--columns` to pick any field. `repositories aggregate` rejects some fields with
HTTP 400; `visibility` is known to work.

## Cases (`cases`)

| Subcommand | Description | Scope |
|------------|-------------|-------|
| `cases list [--filter <FQL> --q <text> --sort field.dir --limit --offset]` | List cases (full detail) | Case Management: Read |
| `cases get --ids <id[,id]>` | Get cases by ID | Case Management: Read |
| `cases create --name --description --severity <lvl> [--status --assignee --assignee-group --tag --description-format]` | Create a case | Case Management: Write |
| `cases update --id [--name --description --severity --status --assignee]` | Change a case's fields | Case Management: Write |
| `cases comment --id --body` | Append a timestamped note to the case description | Case Management: Write |
| `cases assign --id --assignee <uuid>` | Assign a case to a user | Case Management: Write |
| `cases evidence add --id --name --type` | Attach a custom evidence item (e.g. a resource CRN) | Case Management: Write |

A case is the closest Falcon equivalent to recording triage of a Cloud Security
finding: the Cloud Security risk API is read-only (it cannot be commented on or
assigned), so the write-up lives in a case (or an external ticket). `--severity`
is one of `informational`, `low`, `medium`, `high`, `critical`.

There is no case comment endpoint, so `cases comment` appends the note to the
case's markdown description under a `---` rule. All `cases` writes are dry-run by
default; add `--confirm` to execute.

## Write safety: the `--confirm` gate

Every mutating command is **dry-run by default**: `hosts contain` /
`lift-containment` / `hide` / `unhide`, `ioc create` / `delete`, the `netscan`
create/update/delete actions, and every `fcs` create/update/delete (`cloud-groups`,
`groups`, `suppression`, `image-assessment`, `policies`, `registration`,
`compliance controls`), and the `cases` create/update/comment/assign/evidence
writes. Without `--confirm` the command prints the exact request it would send —
method, path, query and body, with secrets redacted — and exits without sending
it. Re-run the identical command with `--confirm` to execute.

Reads a command needs before it writes (for example, fetching the current record)
still run during a dry run; only the write is held back. A dry run of a pure
write needs no credentials.

```bash
# Dry run — prints the plan, calls nothing
falcon hosts contain --ids <aid>

# Execute
falcon hosts contain --ids <aid> --confirm
```

## Output and filtering flags

These apply to `list`-style commands:

```
      --output string       Output format: table, json, jsonl, or toon (default "table")
      --filter string       FQL filter expression (e.g. "severity:'HIGH'")
      --limit int           Maximum number of results to return (default 100)
      --offset int          Starting offset for results
      --sort string         FQL sort expression (e.g. "severity|desc")
      --sort-by string      Sort by column name (prefix - for descending, e.g. -region)
      --columns string      Comma-separated list of columns to display (e.g. id,name,provider)
      --grep string         Case-insensitive substring match across all columns
      --no-headers          Suppress the table header row
      --no-truncate         Disable column value truncation
      --max-col-width int   Maximum column width before truncation (0 = unlimited) (default 50)
```

## Global flags

```
      --config string          Path to config file (default "~/.falcon/config.yaml")
  -p, --profile string         Named credential profile to use (default "default")
  -r, --cloud string           Falcon cloud region (default "autodiscover")
  -f, --cid string             CrowdStrike Customer ID
  -u, --client-id string       OAuth2 Client ID (overrides config)
  -s, --client-secret string   OAuth2 Client Secret (overrides config)
  -m, --member-cid string      Member CID for MSSP / Flight Control
      --base-url string        Override the API base URL (e.g. https://api.us-2.crowdstrike.com)
      --verbose                Enable verbose logging
      --version                Show version
```

## Authentication

The CLI uses CrowdStrike API credentials (OAuth2 client ID and secret). Configure
them interactively:

```bash
falcon auth config
```

Or pass them directly:

```bash
falcon auth config --client-id <YOUR_CLIENT_ID> --client-secret <YOUR_CLIENT_SECRET>
```

Credentials are stored in `~/.falcon/config.yaml`. You can also use environment
variables:

```bash
export FALCON_CLIENT_ID=<YOUR_CLIENT_ID>
export FALCON_CLIENT_SECRET=<YOUR_CLIENT_SECRET>
```

Run `falcon fcs doctor` to see which FCS command groups your API scopes allow. If a
non-FCS command returns `403 scope not permitted`, add the matching scope to your
API client in the Falcon console under **Support and resources → API clients and
keys**.

## Examples

```bash
# Configure credentials interactively
falcon auth config

# List hosts, token-efficient output
falcon hosts list --limit 50 --output toon

# Open detections, newest first
falcon detections list --filter "status:'new'" --sort "created_timestamp|desc"

# Open Spotlight vulnerabilities (filter is required)
falcon spotlight vulnerabilities list --filter "status:'open'"

# Create a custom IOC (dry run, then execute)
falcon ioc create --value evil.example.com --type domain --action detect --severity high
falcon ioc create --value evil.example.com --type domain --action detect --severity high --confirm

# List cloud assets and risks
falcon fcs assets list --filter "cloud_provider:'aws'"
falcon fcs risks list

# List Kubernetes clusters
falcon fcs kubernetes clusters

# List NVA scanners
falcon netscan scanners list

# Check API client permissions
falcon fcs doctor
```

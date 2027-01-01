# Hybrid LLM review

## Goal

Make LLM reviews cheaper without losing advice that is specific to each host.

Today each host gets one large LLM call that lists up to 150 pending updates.
Ten hosts with the same updates cost ten calls, and each call repeats the same
analysis. On a local model that is slow, and only one review runs at a time.

The hybrid review splits the work into three layers:

1. **Evaluate each update once.** The model judges one package upgrade, for
   example `systemd 257.7-1 → 257.8-1 on Debian 13`. labrat caches the answer
   and reuses it on every host that offers the same upgrade.
2. **Summarise each host with a short call.** The model combines the cached
   evaluations with what is specific to the host: the services that use the
   packages, failed services, a pending reboot, tags such as `prod`, and the
   CVEs fixed. The result is the same `llm.Review` that the UI shows today.
3. **Copy reviews between identical hosts.** When a host matches a review that
   already exists on every input (distro, updates, host context and model), labrat copies that
   review and makes no LLM call at all.

Worked example: ten identical Debian 13 LXCs, each with 40 pending updates
built from 15 source packages.

| Mode   | LLM calls |
|--------|-----------|
| Host (today) | 10 large calls |
| Hybrid | 1 call that evaluates the 15 packages in one batch, then 1 summary call. The other 9 hosts copy the review |

Ten hosts on the same distro whose updates mostly overlap cost a few batch calls
plus ten small summary calls.

## Non-goals

- Container images. The LLM still does not review container CVEs (phase 1 decision).
- Sharing evaluations between labrat installs.
- Changing the heuristic risk score or the rules for when a review is queued.
  Auto-review and the review button stay as they are.

## Design

### 1. Unit of evaluation

A **unit** is one source package moving from one version to another on one
distro. Debian and RHEL ship a single source upgrade as many binary packages:
`systemd` produces `systemd`, `libsystemd0`, `udev` and more. Evaluating each
source package once divides the number of evaluations by roughly three.

| Field     | Value |
|-----------|-------|
| `distro`  | The scan's OSV ecosystem when there is one (`Debian:13`, `Ubuntu:24.04`, `AlmaLinux:9`, `Alpine:v3.21`). Otherwise the os-release `ID:VERSION_ID` (`ol:9`), or `windows:<build>`. The scan stores this as a new `distro` column, because the ecosystem is empty for Oracle Linux and for Windows. |
| `unit`    | `Update.Source` when it is set, otherwise `Update.Name`. On Windows it is the KB number. |
| `from`, `to` | The installed and candidate versions. When the binary packages of one source disagree, the highest version is used. |
| `action`  | `upgrade`, `install` or `remove`. |

The cache key is `(distro, unit, from, to, action, model_key, prompt_version)`:

- `model_key` is `provider/model`, for example `openai/qwen3:32b`. Changing the
  model therefore starts a fresh cache. The effort setting is left out of the key on purpose.
- `prompt_version` is a constant in `internal/llm`. Raise it whenever the
  evaluation prompt changes in a way that should throw away old answers.

### 2. Evaluations judge breakage risk only

A unit evaluation answers one question: how likely is this upgrade to break
things on a typical host, and what should an admin watch for?

It does not weigh security value. KEV listings and EPSS scores change daily, and
labrat already holds that data, so the per-host summary adds it from the
current scan. Because of this split, a cached evaluation stays valid for as
long as the package versions stay the same, and those never change.

Each unit in the evaluation prompt carries only facts about the package itself:

- name, versions, action
- jump (`stable`, `minor`, `major`, …), category, advisory ID and severity
- the binary packages it ships (up to 10 names)
- the number of CVEs it fixes

It never carries host facts.

The system prompt reuses the calibration text in today's prompt: stable-channel
backports are low risk, and a reboot is downtime rather than breakage.

The answer for each unit has this schema:

```json
{"id": "u3", "risk": "low|medium|high", "note": "one sentence", "watch": ["optional short items"]}
```

### 3. Batching

Uncached units are sent in batches of 20 (constant `evalBatch`). Each call
returns `{"evals": [ ... ]}`, matched to the units by `id`. Batching keeps a
local model busy for one long call instead of twenty short ones.

| Problem | Handling |
|---------|----------|
| Some IDs are missing or unknown | Store the good answers. Retry the missing units once, in one smaller batch. |
| A batch fails to parse | Split it in half and retry each half, down to single units. |
| A unit still fails | It is recorded as not evaluated. The summary prompt says so and falls back to the heuristic score for that unit. The review succeeds, and a warning goes to the job log. |
| The provider is unreachable | The review job fails, as it does today. Evaluations already stored are kept, so a retry continues where it stopped. |

### 4. Storage

New table:

```sql
CREATE TABLE update_evals (
  distro TEXT NOT NULL, unit TEXT NOT NULL,
  from_ver TEXT NOT NULL, to_ver TEXT NOT NULL, action TEXT NOT NULL,
  model_key TEXT NOT NULL, prompt_version INTEGER NOT NULL,
  risk TEXT NOT NULL, note TEXT NOT NULL, watch TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL, used_at INTEGER NOT NULL,
  PRIMARY KEY (distro, unit, from_ver, to_ver, action, model_key, prompt_version)
);
```

New columns on `scans`:

- `distro TEXT NOT NULL DEFAULT ''`
- `review_fp TEXT NOT NULL DEFAULT ''`, with an index

Store methods:

- `UpdateEvals(ctx, distro, modelKey, ver, units) map[key]Eval` reads the whole batch with one query, and only then updates `used_at`. This keeps the rule of a single DB connection with no nested queries.
- `PutUpdateEvals`
- `ClearUpdateEvals`
- `PruneUpdateEvals(olderThan)`: removes rows not used for 90 days. It runs once a day from the scheduler.
- `ReviewByFingerprint(fp, notOlderThan)`

### 5. Per-host summary

The summary prompt reuses today's host header in `BuildPrompt`: OS, tags, a
pending reboot, failed services, packages in use, the heuristic score and the
vulnerability totals. The update list is replaced by the evaluated units,
shortened like this:

- Units rated medium or high, or flagged as **in use on this host**: one line
  each with the risk, the note and the watch items.
- Units rated low: names only, on one line. For example:
  `31 low-risk units: bash, curl, libxml2, …`
- Units that were not evaluated: listed with their heuristic score.
- Notable CVEs fixed: the same block as today, with KEV, high CVSS or high EPSS.

The system prompt asks the model to weigh the unit evaluations against this
host. A medium unit that nothing on the host uses may not matter. A low unit
that a `prod` host uses for its main service may deserve a restart plan. The
model returns the existing `Review` schema, so the UI and API keep working.

**Shortcut without the LLM:** when every unit is rated low, no service has
failed, no unit is removed and the host has no `prod` tag, labrat writes the
review itself. It reads "low", carries a template summary, and lists
restart and reboot recommendations taken from the update flags. It is marked
`"synth": "rules"`.

A setting can turn the shortcut off. The default is on, because the summary
call would almost always say the same thing.

### 6. Fingerprint and copying

`review_fp` is a sha256 over a canonical encoding of:

- distro, `model_key`, `prompt_version`
- the sorted update keys (the same fields that `sameUpdates` uses today)
- the subset of `InUse` that intersects the updated packages
- failed services, the reboot-pending flag and the sorted tags

Host name, VMID and node are deliberately left out. They have no bearing on the
advice, and leaving them out is what lets hosts copy each other's reviews.

When `autoReview` would queue a review, and again at the start of the review
job, labrat looks for any scan from the last 30 days with the same `review_fp`
and a non-empty review. The same host's earlier scans count too, so this
replaces the reuse logic from PR #6.

When a match is found, labrat copies the review with
`"inherited_from": {"host": "<name>", "scan": <id>}` and makes no LLM call.

### 7. Review job flow in hybrid mode

```
review(host):
  fp := fingerprint(scan)
  if !manual && match := ReviewByFingerprint(fp): copy and return
  units := group updates by (unit, from, to, action)
  cached := UpdateEvals(units)
  for each batch of uncached units: EvaluateUnits, then PutUpdateEvals
  if rules shortcut applies: write rules review
  else: Synthesize(host header, units with evals, vulns)
  store review JSON (mode, counts) and review_fp
```

Behaviour that does not change:

- One review worker runs at a time.
- When ten scans finish together, their reviews queue. The first review fills
  the cache. The next nine either copy its review or hit the cache and make one
  small summary call each.
- The review button counts as manual. It skips the fingerprint copy but still
  uses the cache.
- To force fresh evaluations, clear the cache in Settings.

### 8. The `llm` package

The reviewer becomes a generic structured call that the three prompt builders
share:

```go
type Reviewer interface {
    Name() string                                   // provider/model, also the model_key
    Call(ctx context.Context, system, user string, schema map[string]any) (string, error)
}
func Review(ctx, r, prompt) (*Review, error)           // host mode, unchanged behaviour
func EvaluateUnits(ctx, r, units []Unit) ([]Eval, error)
func Synthesize(ctx, r, prompt string) (*Review, error)
```

Today's Anthropic and OpenAI-compatible code moves behind `Call`. Fallbacks,
JSON schema output and the `response_format` retry are kept. Tests use a fake
`Reviewer` that counts calls.

The `Review` struct gains these optional fields. The JSON stays backward
compatible.

```go
Mode          string     `json:"mode,omitempty"`   // host | hybrid
Synth         string     `json:"synth,omitempty"`  // llm | rules
InheritedFrom *Ref       `json:"inherited_from,omitempty"`
Evaluated     int        `json:"evaluated,omitempty"` // units sent to the model in this job
Cached        int        `json:"cached,omitempty"`
Skipped       int        `json:"skipped,omitempty"`   // units that failed evaluation
```

### 9. Settings

| Key | Values | Default |
|-----|--------|---------|
| `llm_mode` | `host`, `hybrid` | `hybrid` |
| `llm_rules_synth` | `1`, `0` | `1` |

The Settings page LLM card gains:

- a mode selector
- a "skip the LLM when all updates are low risk" checkbox
- the number of cached evaluations, with a **Clear evaluation cache** button that sends a POST and shows a confirmation

### 10. UI and API

- **Host page, LLM review card.** A small line under the heading:
  - "hybrid · 3 new, 12 cached evaluations", or
  - "copied from *host-b* (scan 812)" with a link, or
  - "rules: all updates low risk".
- **Host page, updates table.** A new LLM column holds the unit's risk badge,
  with the note and watch items in `title` and in an expandable row. It is
  empty in host mode, or when no evaluation exists.
- **`GET /api/hosts/{id}`.** Each update gains `llm_eval: {risk, note, watch}`
  when one exists. The review object carries the new fields.

### 11. Migration

- New table and columns are added with `CREATE TABLE IF NOT EXISTS` and guarded `ALTER TABLE`, as in earlier migrations.
- `distro` is filled on the next scan. Older scans have no fingerprint, so they are never copied from. Existing reviews stay readable.
- Switching to `host` mode returns to exactly today's behaviour. The PR #6 reuse logic stays in place for host mode.

## Testing

Tests in `internal/patch` use a fake reviewer:

- Ten identical hosts produce one evaluation call and one summary call. The other nine reviews carry `inherited_from`.
- Two hosts that share 15 units and differ by 3 cost one batch call for host A, then one batch of 3 plus one summary for host B.
- A host where every unit is low makes zero LLM calls, and its review says `synth: rules`. With the shortcut turned off it makes one call.
- A batch with missing IDs triggers a retry, and a unit that fails twice is recorded as skipped.
- Changing the model misses the cache. Clearing the cache empties the table.
- The review button skips the fingerprint copy.
- Host mode still behaves as it does today, including the PR #6 reuse logic.

Tests in `internal/llm`: canonical unit grouping; the fingerprint stays stable when the order of updates changes; prompt shortening; and parsing a batch reply that contains `<think>` tags and code fences.

Tests in `internal/web`: the settings POST for the mode and for clearing the cache, and the host page showing an inherited review and the evaluation badges.

## Resolved questions

1. **Default mode:** `hybrid`.
2. **Rules shortcut:** on by default. Only `llm_rules_synth=0` turns it off.
3. **Debian and Ubuntu `jump=stable` units:** still sent to the model.

## Implementation notes (deviations from the design above)

- **No distro column:** the distro is derived from the scan by `llm.Distro`. Nothing new is stored on scans.
- **Fingerprints** live in a `review_fps(scan_id, fp)` table, which is cascade-deleted with its scan. Scans get no new column.
- **Grouping** uses the exact `(distro, unit, from, to, action)` key. The unit is the KB, else the source package, else the package name.
- **Naming:** the host-mode entry point is `llm.ReviewHost`, because `Review` is the result type.
- **Copies of copies** keep the original `InheritedFrom`, not the intermediate host.
- **Rules reviews and copying:** a review written by rule is not copied while the rules shortcut is off.
- **Manual reviews** never copy. They always evaluate and summarise.
- **Partial evaluation:** a unit that still fails after the retry and the split is skipped and counted as "not evaluated". The rules shortcut never applies while any unit is skipped.

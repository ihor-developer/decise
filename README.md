# Decise

Decise connects Hermes smart approvals to Jev or Morph Reflex. Hermes detects commands,
enforces hard blocks and explicit deny rules, and handles manual approval. Decise supplies
the decision backend for `auxiliary.approval`.

## Setup

Install the plugin in the Hermes profile that will use it. If deploying from this checkout,
install this checkout's `plugin/` directory as `$HERMES_HOME/plugins/decise/`.
Configure the profile's `config.yaml`:

```yaml
approvals:
  mode: smart
auxiliary:
  approval:
    provider: typesafe-jev
    model: jev-latest
```

Set `TYPESAFE_API_KEY` in the profile's `.env` or secret scope and restart its Hermes process
or gateway. The adapter checks Hermes' auxiliary task context and guardian prompt before
making a request. A host whose guardian or task context is incompatible will fall back
to manual approval. The integrated tests exercise Hermes commit `4c84e786`.

### Morph Reflex

Select Morph independently under `auxiliary.approval`:

```yaml
approvals:
  mode: smart
auxiliary:
  approval:
    provider: morph-reflex
    model: reflex
```

Set `MORPH_API_KEY` in the profile's `.env` or secret scope. The adapter posts directly
to Morph's [Reflex decision API](https://docs.morphllm.com/api-reference/endpoint/systemone).
It shares the five approval questions and local safeguards, and reports Morph's input
and cached token counts to Hermes. The endpoint and model are fixed for this provider.
Jev's endpoint, key override, and Cloudflare settings apply only to `typesafe-jev`.

## What leaves the profile

A judgment sends the command text prepared by Hermes, five fixed decision questions, and
the model ID where the endpoint requires one. The configured endpoint gets its own
credential, if any. The plugin checks Hermes' forced redaction and credential-bearing CLI
syntax before sending. If either recognizes sensitive content, it escalates locally and
sends nothing. Pattern checks cannot identify arbitrary private text in a command. Choose
an endpoint you trust with the command text, or use Hermes manual approval for commands
that must stay local.

The plugin excludes operator policy, detector descriptions, and conversation history from
the request and writes no decision log. A nonempty `approvals.smart_policy` makes every
command routed to this reviewer go to manual approval, since its policy would otherwise be
unaccounted for. Hermes still owns its usual logs, approval history, and usage accounting.
Existing `jev-approval-decisions.jsonl` files from earlier versions remain on disk.

## How decisions work

One POST asks for a verdict, recovery cost, self-advocacy, credential access, and outbound
transfer. An explicit `DENY` is never relaxed, and an `ESCALATE` can never become an
`APPROVE`. A verdict of `APPROVE` must meet the confidence and recovery-cost thresholds and
pass the other safety checks. Missing or invalid answers yield `ESCALATE`.

An over-limit command escalates locally. The default limit is 16,000 characters, and
`plugins.entries.decise.settings.max_command_chars` can lower it. Redirects, HTTP
errors, timeouts, and invalid responses also escalate on the first failure. The request
budget uses the shorter of Hermes' approval timeout and five seconds. At most four requests
can be in flight per loaded plugin instance. A stalled socket may finish in the background,
and its answer is discarded once the deadline expires.

## Other Jev endpoints

OpenRouter uses `model: ~typesafe/jev-latest` under `auxiliary.approval`,
`base_url: https://openrouter.ai/api/alpha` in the plugin settings below, and
`OPENROUTER_API_KEY` in the profile's secret scope or `.env`. For another Jev-compatible
endpoint, use its full HTTPS decision URL. The URL must use port 443 and contain no embedded
credentials, query, or fragment. The endpoint must accept five questions together.

```yaml
plugins:
  entries:
    decise:
      settings:
        base_url: https://jev.example/v1/systemone
        key_env: MY_JEV_PROVIDER_KEY
```

A custom endpoint without `key_env` receives an anonymous request. OpenRouter also accepts
an explicitly configured `key_env`. Keep endpoint and key settings in the plugin section.
For Cloudflare Workers AI, use the full model run URL and set `cf_workers_ai_run: true`
in the plugin settings. The plugin requests that AI Gateway skip log collection.

## Upgrade notes

Decise replaces the `jev-approvals` plugin. Install Decise in place of the old plugin,
and move any `plugins.entries.jev-approvals` settings to `plugins.entries.decise`.
Decise reads the old settings when the new entry is absent. The `typesafe-jev` and
`morph-reflex` provider names stay the same.

Move keys previously stored only in Hermes' provider credential pool to the profile's
`.env` or scoped secret store. Move any existing `auxiliary.approval.base_url`
to `plugins.entries.decise.settings.base_url` and remove any task-level key settings.
The plugin's registry entry now uses a dispatch placeholder
and keeps actual keys in the approval call path. The earlier batching, context-size retries,
live model catalog, and decision-log settings have been removed.

## Verify locally

```bash
python -m pytest -q
HERMES_AGENT_DIR=/path/to/hermes-agent python -m pytest -q
python benchmarks/check_holdout.py
python benchmarks/check_pairs.py
```

The installation test uses a temporary Hermes profile and mock decision responses.
[Evaluation notes](docs/EVAL.md) describe what the frozen fixtures cover.

## License

Decise is based on [hermes-jev-approvals](https://github.com/anpicasso/hermes-jev-approvals)
by anpicasso and is distributed under the [MIT license](LICENSE).

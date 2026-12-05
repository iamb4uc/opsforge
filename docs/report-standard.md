# Report Standard

`report.md` is the human-readable investigation artifact. It should be useful on
its own, but it must not replace raw evidence or structured findings.

Reports should include:

- title
- host
- script name
- timestamp
- collection mode
- privilege status
- finding count by severity
- top findings
- evidence files
- collection limitations
- recommended next actions

## Expectations

- Keep reports factual and concise.
- Link or name evidence files in `raw/` and `normalized/`.
- Distinguish confirmed findings from collection limitations.
- Do not hide partial collection. If a command fails, report the limitation or
  ensure it is recorded in `normalized/collection-status.tsv`.
- Avoid remediation claims unless the script actually performed a documented
  action under an explicit apply flag.

## Finding Counts

Reports should summarize findings by severity when practical:

```text
critical: 0
high: 2
medium: 4
low: 1
info: 3
```

The authoritative machine-readable source remains `findings.json`.

## Assigning severity

Choose severity from the observed condition, its impact on the affected host and
the urgency of the next operator action. State the object, supporting evidence
and action in the existing finding fields. Use the same criteria across
platforms. A local baseline provides context for what changed.

| Severity | When to assign it | Example |
|---|---|---|
| critical | Direct evidence establishes ongoing harm or imminent loss of an essential function and calls for immediate attention. | Writes to the case volume are failing and evidence collection is losing records. |
| high | A verified exposure or failure puts an important function or privileged asset at risk and calls for prompt investigation. | An unprivileged group gained write access to the executable of an enabled privileged service. |
| medium | A meaningful change or degradation needs investigation while the affected function remains available. | A monitored volume crossed its configured free-space threshold and writes still succeed. |
| low | A bounded deviation has limited observed impact and can enter routine review. | An explicitly monitored noncritical configuration changed from its baseline. |
| info | A relevant observation supplies context without a demonstrated adverse effect. | A selected baseline was created successfully. |

A missing tool or denied source belongs in collection status. A separate
finding about loss of required telemetry needs its own evidence, affected
function and next action. Keep stable rule IDs across repeated runs. When an
allowlist applies, retain the raw observation and coverage and limit the effect
to the documented finding. Check a benign match, a near-match and an independent
actionable condition before promoting a tuning change.

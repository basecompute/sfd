# ai-operations

Detections over AI agent and model telemetry, from span metadata only. Prompt and response
content is never required.

## Inputs

Spans that follow the OpenTelemetry GenAI semantic conventions, as JSON lines
(`fixtures/mappings/otel-genai-spans.yaml`) or through an OpenTelemetry Collector
(`fixtures/mappings/otel-genai.otlp.json`).

| Event kind | Required | Used for |
|---|---|---|
| `genai.execute_tool` | yes | Tool-call detections |
| `genai.chat` | yes | Token and model-failure detections |
| `genai.invoke_agent` | no | Stalled-workflow detection |

If an exporter captures message or tool-argument content, label those records
`classification: confidential` so the data policy applies to them.

## Detections

| Finding | Severity | Raised when |
|---|---|---|
| `ai.privileged_tool_call` | high | An agent calls a privileged tool (`shell_exec`, `export_customer_db`, `delete_records`). Mandatory: a model cannot dismiss it |
| `ai.repeated_tool_calls` | medium | More than 40 calls of one tool by one agent in 5 minutes |
| `ai.tool_failure_burst` | medium | 10 or more failed tool calls by one agent in 10 minutes |
| `ai.model_failure_burst` | medium | 10 or more failed model calls by one agent in 10 minutes |
| `ai.abnormal_token_consumption` | medium | Output tokens at least 3 times the agent's baseline while request volume is steady |
| `ai.stalled_workflow` | medium | An agent invocation runs longer than 10 minutes |
| `ai.new_tool_use` | low | An agent calls a tool it has not used before (after a 4-hour learning period) |
| `ai.runaway_agent` | high | Two of the above signals on one agent within an hour |

## Limits

Content-level attacks such as prompt injection are not detected from metadata. Unauthorised
data movement is detected only when it goes through a privileged tool.

## Investigation

`investigators/ai-operations-investigator.yaml` defines the pack's investigator. The defaults
in the deployment configuration grant it a model role and evidence scope.

## Evaluation

`fixtures/` holds synthetic scenarios, benign and malicious, and `evaluations/` the findings
each must produce. Run them with `cargo test -p sfd-packs`.

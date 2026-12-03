# owt-llm: design

One transport for the model APIs apps on owt-stack call: Anthropic's Messages API
(text, vision, structured output, streaming), OpenAI's Responses API (text,
structured output, conversation chaining) and OpenAI's Images API (generation and
edits). Before this crate, each app carried its own client, each with its own
`anthropic-version` constant, retry rule, timeout, error classification and log
redaction. This document says what the crate owns, what stays in the apps, and what
each app needs to adopt it.

## Principles

1. **Transport and hygiene are shared; policy is the app's.** The crate builds the
   request, sends it to an allowed host, retries what is worth retrying, times out,
   logs without bodies and reports usage. It does not decide whether a call may be
   made (budgets, quotas, consent), whether an answer may be shown (moderation,
   refusal handling, PHI rules) or what a call costs (price tables). It gives hooks
   for each.
2. **Nothing sensitive leaves through the side doors.** Prompt and response bodies
   never reach a log line, an error's `Display`, or a `Debug` of the crate's types. The
   API key never does either.
3. **The endpoints are closed.** The clients can reach `POST /v1/messages`
   (Anthropic) and `POST /v1/responses`, `POST /v1/images/generations` /
   `POST /v1/images/edits` (OpenAI), and nothing else: no Batches, no Files, no arbitrary path. A base URL is an origin checked
   against a host allow-list at start-up, and redirects are never followed.
4. **Tests never touch the network.** A `Fake` transport stands in for either API
   behind the real client, so an app's tests exercise its retry, hook and logging
   paths too, and see every request it would have sent.

## Shared versus app-specific

| Concern | In owt-llm | In the app |
|---|---|---|
| Messages request/response | Typed `MessagesRequest` / `MessagesResponse`; content blocks (text, image, tool use/result) typed, anything else (thinking, server-tool blocks, documents) kept as raw JSON so it round-trips unchanged | Prompts, models, schemas, tools |
| Structured output | `OutputConfig { effort, format }`, `Format::json_schema`, `MessagesResponse::json::<T>()` | The schema and what a bad answer means |
| Streaming | `Anthropic::stream(&req, on_text)`: SSE read chunk by chunk, text handed over as written, the final message assembled exactly as the non-streamed API returns it | Where the text goes (SSE to a browser, a draft) |
| Prompt caching | `CacheControl` (5-minute or 1-hour) on system/content blocks and the top-level automatic breakpoint; cache read/write tokens in `Usage` | What to mark cacheable and in what order |
| Stop reasons | `StopReason` enum (unknown values kept as `Other`), `refusal()` with `stop_details` | Whether a refusal or `max_tokens` is an error, a retry or a message to the user |
| Retries | 429, 529, 5xx, 408/409 and transport errors, up to `max_retries`; exponential backoff with full jitter; `retry-after` / `retry-after-ms` honoured; `x-should-retry` obeyed; a `retry-after` beyond `max_retry_after` is returned to the caller instead of slept on | Job-level retry (a queue that reschedules) sets `max_retries = 0` and reads `Error::retry_after` |
| Timeouts | Connect timeout, a total per attempt for non-streamed calls, an idle timeout between stream chunks | Per-call deadlines tighter than the defaults (`MessagesRequest::timeout`) |
| Host allow-list | Default `api.anthropic.com` / `api.openai.com`; `allowed_hosts` to replace it; base URL must be an https origin; loopback http only when `allow_loopback_http()` is called; no redirects | Its own list (a proxy, a regional host) and when loopback is allowed |
| Beta features | `beta(...)` on the client, `betas` on a request; `no_betas()` makes any beta a configuration error | Which betas are allowed (none for PHI) |
| Accounting | `Usage` (input, output, cache read/write, image in/out tokens) on every response and every `CallRecord`; `Usage::cost_usd(&Pricing)` with app-supplied rates | Price tables, budgets, quotas, ledgers (`ai_calls` rows, audit events) |
| Admission | `Observer::admit` runs before every call and can refuse it (`Error::Denied`) | The rule: budget left, consent given, feature on |
| Records | `Observer::record` gets one `CallRecord` per call: provider, model, label, request id, attempts, latency, usage, stop reason, error kind | Persisting it (DB row, metric, audit) |
| Logging | One `tracing` event per call at `owt_llm` target: ids, model, label, attempts, status, latency, tokens. Errors log status and error type only | Anything more, under its own rules |
| Errors | `Error` with `is_retryable`, `retry_after`, `status`, `kind`; the provider's message is available through `provider_message()` but never in `Display` | Mapping to its own error type |
| Test double | `Fake`: scripted replies (text, JSON, refusal, `max_tokens`, 429/529, moderation block, image), a fallback closure, every request recorded (path, body, header names) | Its fixtures, its own deterministic "offline" model for dev mode |
| OpenAI text | `OpenAiResponses::responses(&ResponsesRequest)`: `instructions`, text `input`, `previous_response_id`, a strict `json_schema` (`text.format`), `max_output_tokens`; the answer's `output_text` parts joined, `json::<T>()`, `refusal()`, `incomplete_reason()`, the response id, usage (cached input as cache reads) | Prompts, models, schemas, what an incomplete or refused answer means |
| Configuration | `from_env()` on each client: `ANTHROPIC_API_KEY` / `OPENAI_API_KEY`, optional `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL`, `OPENAI_ORG_ID`, `LLM_ALLOWED_HOSTS`; returns the builder | Anything else it configures, other variable names (by calling the builder itself) |
| OpenAI images | `OpenAiImages::images(&ImageRequest)`: generations, or edits when the request carries input images; base64 decoded; usage including image tokens; safety declines as `Error::Blocked` (a 4xx whose code, type or message names the safety system or the content policy, matched by the public `openai::is_safety_decline`; the message is never kept); a 200 without an image as `Blocked { code: "no_image", usage }` with the reported usage, also in the `CallRecord` | Prompt text, size/quality choices, estimated usage when none is reported |
| Moderation | none | The app (a moderation call of its own, a vision check) |
| PHI rules | The guarantees above (closed endpoints, no bodies in logs, no betas on request) | Which data may be sent, audit of each call, BAA scope |

## API surface (v0.17)

```text
owt_llm
├── Anthropic                  client; Anthropic::builder(key) → Builder<Anthropic>
│   ├── messages(&MessagesRequest) -> Result<MessagesResponse, Error>
│   └── stream(&MessagesRequest, &mut dyn FnMut(&str)) -> Result<MessagesResponse, Error>
├── OpenAiResponses            client; OpenAiResponses::builder(key) → Builder<OpenAiResponses>
│   └── responses(&ResponsesRequest) -> Result<ResponsesResponse, Error>
├── OpenAiImages               client; OpenAiImages::builder(key) → Builder<OpenAiImages>
│   └── images(&ImageRequest) -> Result<ImageResponse, Error>
│                              each client: builder, from_env, fake
├── Builder<C>                 base_url, allowed_hosts, allow_loopback_http, timeouts,
│                              retry, observer, fake, build; Anthropic: beta, no_betas;
│                              OpenAI: organization
├── anthropic::{MessagesRequest, Message, Role, Block, ImageSource, CacheControl,
│               OutputConfig, Effort, Format, MessagesResponse, StopReason, StopDetails,
│               API_VERSION}
├── openai::{ResponsesRequest, ResponsesResponse,
│            ImageRequest, InputImage, ImageResponse, GeneratedImage,
│            is_safety_decline}
├── Retry, Timeouts            policies with defaults
├── Observer, CallInfo, CallRecord, CallLog (an Observer that keeps records, for tests)
├── Usage, Pricing, Provider
├── Error
└── Fake, FakeReply, Seen      the test transport
```

The clients are concrete types, not traits: an app keeps `Anthropic` in its state
and its tests build the same type over a `Fake`, so no `dyn` trait or `async_trait`
is needed. An app that wants a trait of its own (to swap in an offline model in dev mode)
keeps it and implements it with the client.

### Defaults

- `anthropic-version: 2026-10-21` (`anthropic::API_VERSION`). The request types have no
  `temperature`, `top_p` or `top_k`: that version rejects them.
- Timeouts: connect 10 s; a non-streamed attempt 10 min (Anthropic, OpenAI text) or
  5 min (OpenAI images, which take up to two minutes at high quality); a stream's idle gap 2 min
  (Anthropic sends pings during long thinking).
- Retry: 2 retries, first backoff 500 ms, cap 8 s, `retry-after` honoured up to 60 s.
- Hosts: `api.anthropic.com`, `api.openai.com`.

### Configuration from the environment

Each client has `from_env()`, which reads the variables the providers' own SDKs read
and returns the builder (so an observer, retry policy or timeouts can still be set):

- `ANTHROPIC_API_KEY` / `OPENAI_API_KEY`: the key, required.
- `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL`: the origin, optional, per provider. One
  shared `LLM_BASE_URL` was rejected: an app calling both providers needs two
  origins, and the per-provider names are the ones operators already set. A trailing
  `/v1` on `OPENAI_BASE_URL` (the OpenAI SDK's form) is dropped.
- `OPENAI_ORG_ID`: the `OpenAI-Organization` header, optional.
- `LLM_ALLOWED_HOSTS`: comma-separated hosts replacing the provider's own list,
  optional, one for both providers. A base URL is never added to the list by itself
  being set: pointing a client at a proxy takes two variables, on purpose.

An empty variable counts as unset. A missing key is `Error::Config` naming the
variable; a base URL off the list is `Error::Config` naming the variable. No error
quotes a value.

### Why raw HTTP

There is no official Anthropic or OpenAI SDK for Rust. Every app already calls the
Messages API over `reqwest`; the crate keeps that, on the workspace's `reqwest`, and
adds no dependency beyond `base64`.

## Logging and redaction

- The per-call event carries: `provider`, `model`, `label` (the app's operation name),
  `request_id` (the provider's header), `message_id`, `attempts`, `status`,
  `latency_ms`, the token counts and `stop_reason`. Never a prompt, a completion, an
  image, a schema or the key.
- `Error`'s `Display` is the status and the provider's error type (`429
  rate_limit_error`), the transport failure class (`timed out`, `connect`), or a
  decode failure's position. A JSON decode error never quotes the body (serde's
  messages can include values). The provider's own message (useful in development,
  possibly echoing input) is kept, clipped to 300 characters, behind
  `Error::provider_message()`, except on `Error::Blocked`: a safety decline's message
  is matched to classify it and then dropped, since it is the likeliest to quote the
  prompt.
- `Debug` of `MessagesRequest`, `MessagesResponse`, `ImageRequest`, `ImageResponse`
  and the clients prints model, counts and ids only.

## Retries in detail

An attempt is retried when it fails with a transport error (connect, timeout) or a
status of 408, 409, 429, 529 or any 5xx, unless the response says
`x-should-retry: false`; a response saying `x-should-retry: true` is retried whatever
its status. The wait before retry *n* is `retry-after-ms` or `retry-after` (seconds)
when present, otherwise a random duration in `[0, min(cap, initial × 2ⁿ)]`. When the
provider asks for longer than `max_retry_after`, the crate stops and returns the
error, with `Error::retry_after()` set, so a job queue can reschedule instead of a
request thread sleeping for minutes. A stream is retried only until its first event
arrives: after that, text has reached the caller.

## Not in scope

- Message Batches, Files, token counting and Models endpoints (an app handling
  health data may not use the first two; no app calls the others). Adding one is a new method and a
  new `Endpoint` variant, not a new client.
- OpenAI Chat Completions, Responses streaming, Responses tools and multi-part
  `input`. The Responses client covers text in, text or schema-bound JSON out, and
  chaining; `ResponsesRequest::field` sets any other top-level field.
- Tool-use loops, agents, MCP. The types carry tool definitions and tool blocks so an
  app can run its own loop.
- Budgets, quotas, moderation, consent, audit, price tables.

## Adoption per app

Each adoption is its own PR in the app after the release that ships owt-llm. The
apps are private, so this section describes them by shape; the per-app notes live
with the coordinator.

### An app with a raw-HTTP Messages client, streaming and job-level retries

- Replace its client and SSE parser with `Anthropic::messages` / `Anthropic::stream`;
  keep its own `Llm`-style trait and offline model, implemented over the client.
- Its request builder becomes a `MessagesRequest`: cached system blocks are
  `Block::text(..).cached()`, a schema is `Format::json_schema`, effort is `Effort`.
- Its stop-reason policy (refusal blocked, JSON cut off at `max_tokens` fatal, prose cut
  off marked truncated) stays in the app, reading `StopReason`.
- Its error classification maps from `owt_llm::Error` (`is_retryable`). A queue that
  retries jobs builds the client with `Retry::none()`.
- Its per-call ledger rows come from `Observer::record` (the label is its operation
  name); quotas may move to `Observer::admit` or stay where they are.

### An app that sends health data

- Build with `allowed_hosts(&["api.anthropic.com"])`, `no_betas()`, and
  `allow_loopback_http()` only under `cfg(test)`; the builder's origin check replaces
  its own (https, no path, query, credentials or port, listed host). owt-llm has no
  Batches or Files endpoint and its `Block` has no file reference. `Block::Raw` does
  let a caller send any JSON block, so such an app keeps its own text-only request
  type (and the compile-fail tests on it) and converts it.
- An `Observer` writes its audit event per call: `CallRecord` has the request id,
  model, tokens and outcome, never content.
- Note drafts use the default retries (`Retry::default()`, decided 2026-12-02): a
  draft is requested while the clinician waits, and a retried 429 or 529 is better
  than a failed draft. Audit records one `CallRecord` per call, so the attempts
  count shows the retries.

### An app with vision and image edits

- Vision: `Block::image_base64("image/jpeg", bytes)` plus a text block.
- Image edits: `OpenAiImages::images` with input images; `Error::Blocked` replaces
  sniffing the error body for `moderation_blocked`, `safety` or `content_policy`, and
  `ImageResponse::usage` (or `Error::usage()` for a 200 without an image) replaces its
  own usage parser. An estimated usage for answers that report none, and any other
  image provider, stay in the app.

### An app with image generation only

- `OpenAiImages::images(&ImageRequest { model, prompt, size, output_format, .. })`,
  first image's bytes, replaces its client; its timeout moves to `Timeouts`.

### An app that calls OpenAI's Responses API for text

- Its raw client becomes `OpenAiResponses`: each call is a `ResponsesRequest` with
  `instructions`, the input text, `previous(id)` for a follow-up ("that one is
  taken"), a strict `json_schema(name, schema)` and the call's own `timeout`; the
  answer's `json::<T>()` and `id` replace its own output-text parser.
- Its configuration can move to `OpenAiResponses::from_env()` (`OPENAI_API_KEY`,
  `OPENAI_BASE_URL` with or without `/v1`, `OPENAI_ORG_ID`); an app keeping other
  variable names calls the builder with its own values.
- Its fallbacks for a failed call (an offline model, exact-match grouping) stay in the
  app and now also see retried 429s and 5xx before giving up.
- Tests script `FakeReply::response_json` behind `OpenAiResponses::fake`.

## Decisions

- **2026-11-30: a shared crate.** The per-app clients become one owt-stack crate,
  `owt-llm`, with the scope above (approved by the user).
- **2026-12-02: OpenAI text.** `OpenAiResponses` covers the Responses API calls an app
  makes for text (structured output and chaining), so it moves to owt-llm instead of
  keeping its own client or moving to Anthropic.
- **2026-12-02: `from_env`.** Each client reads the SDKs' variable names, a base URL
  per provider (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`), and one optional
  `LLM_ALLOWED_HOSTS`. Errors name the variable, never the value.
- **2026-12-02: retries for health-data drafts.** The app that sends health data uses
  `Retry::default()` for note drafts rather than `Retry::none()`.
- **Open: the API version** is a constant (`anthropic::API_VERSION`), not a setting,
  while every app is on it.

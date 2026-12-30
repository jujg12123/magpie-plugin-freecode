// Pure-function unit tests for the freecode magpie plugin.
import { strict as assert } from "node:assert"
import { parseEnvelope, toAnthropic } from "./freecode.mjs"

// parseEnvelope cases
{
  const body = `{"queued":false}\n{"status":200,"headers":[["content-type","application/json; charset=utf-8"],["x-freecode-request-id","mdl_x"]]}\n{"id":"msg_1","type":"message","content":[{"type":"text","text":"hi"}]}\n`
  const { status, headers, payload } = parseEnvelope(body)
  assert.equal(status, 200)
  assert.equal(headers["content-type"], "application/json; charset=utf-8")
  assert.equal(headers["x-freecode-request-id"], "mdl_x")
  assert.match(payload, /"id":"msg_1"/)
  assert.ok(!payload.includes("queued"), "payload must not contain the queued line")
}

{
  const sse = `{"queued":false}\n{"status":200,"headers":[["content-type","text/event-stream; charset=utf-8"]]}\nevent: content_block_delta\ndata: {"type":"content_block_delta","delta":{"text":"a"}}\n\nevent: message_stop\ndata: {"type":"message_stop"}\n\n`
  const { status, headers, payload } = parseEnvelope(sse)
  assert.equal(status, 200)
  assert.match(headers["content-type"], /text\/event-stream/)
  assert.ok(payload.includes("event: message_stop"), "SSE frames must survive")
  assert.ok(payload.includes("\n\n"), "blank-line frame separators must survive")
}

{
  const errBody = `{"queued":false}\n{"status":429,"headers":[["content-type","application/json"]]}\n{"type":"error","error":{"type":"rate_limit_error","message":"slow down","code":"model_rate_limited"}}\n`
  const { status, payload } = parseEnvelope(errBody)
  assert.equal(status, 429)
  assert.match(payload, /model_rate_limited/)
}

{
  const legacy = `{"id":"msg_old","content":[]}`
  const { status, headers, payload } = parseEnvelope(legacy)
  assert.equal(status, 200)
  assert.equal(headers, null)
  assert.equal(payload, legacy)
}

// toAnthropic cases
{
  const anth = toAnthropic({
    model: "freecode/free",
    max_tokens: 123,
    messages: [
      { role: "system", content: "be concise" },
      { role: "user", content: "hi" },
      { role: "assistant", content: "hello" },
      { role: "user", content: "more" },
    ],
  })
  assert.equal(anth.model, "freecode/free")
  assert.equal(anth.max_tokens, 123)
  assert.equal(anth.messages.length, 3)
  assert.deepEqual(anth.messages[0], { role: "user", content: [{ type: "text", text: "hi" }] })
  // cache breakpoints are opt-in (FREECODE_CACHE_BREAKPOINTS=1); off by default
  assert.equal(anth.system, "be concise")
  assert.ok(!anth.messages.some((m) => JSON.stringify(m).includes("cache_control")), "no cache_control by default")
}

{
  // with the env flag the system prompt and last user text block carry
  // ephemeral cache breakpoints
  const prev = process.env.FREECODE_CACHE_BREAKPOINTS
  process.env.FREECODE_CACHE_BREAKPOINTS = "1"
  const anth = toAnthropic({
    model: "freecode/free",
    messages: [
      { role: "system", content: "be concise" },
      { role: "user", content: "a" },
      { role: "assistant", content: "b" },
      { role: "user", content: "c" },
    ],
  })
  if (prev === undefined) delete process.env.FREECODE_CACHE_BREAKPOINTS
  else process.env.FREECODE_CACHE_BREAKPOINTS = prev
  assert.equal(anth.system[0].text, "be concise")
  assert.deepEqual(anth.system[0].cache_control, { type: "ephemeral" })
  assert.deepEqual(anth.messages[anth.messages.length - 1].content[0].cache_control, { type: "ephemeral" })
  assert.ok(!anth.messages[0].content[0].cache_control, "non-last user untouched")
}

{
  // tool call round-trip: assistant tool_use -> user tool_result
  const anth = toAnthropic({
    model: "freecode/free",
    messages: [
      { role: "user", content: "weather?" },
      { role: "assistant", content: "", tool_calls: [
        { id: "call_1", type: "function", function: { name: "get_weather", arguments: "{\"city\":\"x\"}" } },
      ] },
      { role: "tool", tool_call_id: "call_1", content: "sunny" },
      { role: "user", content: "thanks" },
    ],
    tools: [{ type: "function", function: { name: "get_weather", description: "weather lookup", parameters: { type: "object", properties: { city: { type: "string" } } } } }],
    tool_choice: "auto",
  })
  assert.equal(anth.tools.length, 1)
  assert.equal(anth.tools[0].name, "get_weather")
  assert.deepEqual(anth.tools[0].input_schema.properties.city, { type: "string" })
  assert.deepEqual(anth.tool_choice, { type: "auto" })
  // assistant message has tool_use block
  const assistant = anth.messages.find((m) => m.role === "assistant")
  assert.equal(assistant.content[0].type, "tool_use")
  assert.equal(assistant.content[0].name, "get_weather")
  assert.deepEqual(assistant.content[0].input, { city: "x" })
  // the tool result attaches to the assistant turn
  const withResult = anth.messages.find((m) => m.role === "assistant" && m.content.some((b) => b.type === "tool_result"))
  const result = withResult?.content?.find((b) => b.type === "tool_result")
  assert.ok(result, "tool_result must be attached")
  assert.equal(result.tool_use_id, "call_1")
  assert.equal(result.content, "sunny")
}

// anthropicToOpenAI (non-stream)
{
  const { anthropicToOpenAI } = await import("./freecode.mjs")
  const out = anthropicToOpenAI(`{"id":"msg_a","type":"message","role":"assistant","model":"free","content":[{"type":"text","text":"42"}],"stop_reason":"end_turn","usage":{"input_tokens":3,"output_tokens":2}}`)
  assert.equal(out.choices[0].message.content, "42")
  assert.equal(out.choices[0].finish_reason, "end_turn")
  const err = anthropicToOpenAI(`{"type":"error","error":{"type":"api_error","message":"boom"}}`)
  assert.equal(err.error.message, "boom")
}

// SSE stream conversion
{
  const { anthropicToOpenAIStream } = await import("./freecode.mjs")
  const sse = `event: message_start\ndata: {"type":"message_start","message":{"id":"msg_s1","type":"message","role":"assistant","model":"free"}}\n\n` +
    `event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"4"}}\n\n` +
    `event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"end_turn"}}\n\n` +
    `event: message_stop\ndata: {"type":"message_stop"}\n\n`
  const out = anthropicToOpenAIStream(sse)
  assert.ok(out.includes('"role":"assistant"'))
  assert.ok(out.includes('"content":"4"'))
  assert.ok(out.includes('"finish_reason":"end_turn"'))
  assert.ok(out.includes("data: [DONE]"))
  // tool_use start + input_json_delta
  const toolSse = `event: content_block_start\ndata: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"tu_1","name":"lookup","input":{}}}\n\n` +
    `event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\\"q\\":"}}\n\n` +
    `event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"\\"x\\"}"}}\n\n` +
    `event: content_block_stop\ndata: {"type":"content_block_stop","index":0}\n\n`
  const tout = anthropicToOpenAIStream(toolSse)
  assert.ok(tout.includes('"tool_calls"'))
  assert.ok(tout.includes('"name":"lookup"'))
}

console.log("pure-function tests: OK")
// ---- synthetic identity machinery -----------------------------------------
{
  const { syntheticParts, syntheticRotationSeed, deviceVerificationRequired } = await import("./freecode.mjs")
  const seedA = "h1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  const seedB = "h1_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  const a1 = syntheticParts(seedA)
  const a2 = syntheticParts(seedA)
  const b = syntheticParts(seedB)
  assert.equal(JSON.stringify(a1), JSON.stringify(a2), "same seed must be stable")
  assert.notDeepEqual(a1, b, "different seeds must differ")
  assert.match(a1.machineID, /^[0-9a-f]{32}$/, "machine-id format")
  assert.match(a1.hostname, /^[a-z]+-[0-9a-f]{4}$/, "hostname format: " + a1.hostname)
  for (const m of a1.macs) assert.match(m, /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/, "mac format: " + m)
  assert.ok(a1.macs.length === 1 || a1.macs.length === 2, "1-2 macs")
  // rotation changes the identity; same rotation is stable
  const r0 = syntheticParts(syntheticRotationSeed(seedA, 0))
  const r1 = syntheticParts(syntheticRotationSeed(seedA, 1))
  const r1b = syntheticParts(syntheticRotationSeed(seedA, 1))
  assert.notDeepEqual(r0, r1, "rotation must yield a different identity")
  assert.deepEqual(r1, r1b, "same rotation must be stable")
  assert.notDeepEqual(r0, r1b, "rotation 0 and 1 differ")
  // error detection
  assert.ok(deviceVerificationRequired('{"code":"device_verification_required"}'))
  assert.ok(deviceVerificationRequired("couldn't verify this device"))
  assert.ok(!deviceVerificationRequired('{"code":"model_rate_limited"}'))
}

console.log("synthetic tests: OK")

// ---- review regression tests ---------------------------------------------
{
  const { sharedAccount, anthropicToOpenAI, anthropicToOpenAIStream } = await import("./freecode.mjs")

  // account singleton: same id -> same instance
  const a1 = sharedAccount({ id: "rev-1", refresh_token: "r1" })
  const a2 = sharedAccount({ id: "rev-1", refresh_token: "r2" })
  assert.equal(a1, a2, "sharedAccount must return the cached instance")
  assert.equal(a1.refresh_token, "r1", "cached instance wins")
  const b1 = sharedAccount({ id: "rev-2", refresh_token: "x" })
  assert.notEqual(a1, b1, "different ids differ")

  // non-stream response with tool_use blocks -> OpenAI tool_calls
  const out = anthropicToOpenAI(`{"id":"msg_t","type":"message","role":"assistant","model":"free","content":[
    {"type":"text","text":"checking"},
    {"type":"tool_use","id":"tu1","name":"lookup","input":{"q":"x"}}
  ],"stop_reason":"tool_use","usage":{"input_tokens":1,"output_tokens":2}}`)
  assert.equal(out.choices[0].message.content, "checking")
  assert.ok(out.choices[0].message.tool_calls, "tool_calls must be present")
  assert.equal(out.choices[0].message.tool_calls[0].function.name, "lookup")
  assert.equal(out.choices[0].message.tool_calls[0].function.arguments, '{"q":"x"}')
  assert.equal(out.choices[0].finish_reason, "tool_use")

  // streaming: tool argument deltas use the tool ordinal, not the Anthropic
  // block index (here the text block shifts the tool block to index 1)
  const toolSse = `event: content_block_start\ndata: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}\n\n` +
    `event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}\n\n` +
    `event: content_block_start\ndata: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"tu1","name":"lookup","input":{}}}\n\n` +
    `event: content_block_delta\ndata: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\\"q\\":"}}\n\n` +
    `event: message_stop\ndata: {"type":"message_stop"}\n\n`
  const tout = anthropicToOpenAIStream(toolSse)
  const argChunks = tout.split("\n\n").filter((c) => c.includes('"arguments":'))
  assert.ok(argChunks.length >= 2, "tool start + arguments delta chunks expected, got " + argChunks.length)
  const startChunk = argChunks[0]
  assert.ok(startChunk.includes('"index":0'), "tool call index must be 0, got: " + startChunk.slice(0, 160))
  const argsDelta = argChunks.find((c) => c.includes('{\\"q\\":'))
  assert.ok(argsDelta, "arguments delta must carry the partial json: " + tout.slice(0, 400))
  assert.ok(argsDelta.includes('"index":0'), "arguments delta index must be 0: " + argsDelta.slice(0, 200))
  assert.ok(!argsDelta.includes('"index":1'), "must not use the Anthropic block index")
}

console.log("review regression tests: OK")

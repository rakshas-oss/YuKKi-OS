import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const read = async (relative) =>
  readFile(new URL(relative, import.meta.url), "utf8");

const app = await read("../app.js");
const nativeHost = await read("../../browser-runtime/src/main.rs");
const history = await read("../../browser-runtime/src/failure_history.rs");
const utility = await read("../../browser-runtime/assets/crawler.html");
const docs = await read("../../docs/BROWSER_FAILURE_HISTORY.md");

assert.match(app, /MAX_GATEWAY_RESPONSE_BYTES\s*=\s*2\s*\*\s*1024\s*\*\s*1024/);
assert.match(app, /MAX_WASM_MODULE_BYTES\s*=\s*4\s*\*\s*1024\s*\*\s*1024/);
assert.match(app, /MAX_RESPONSE_CHUNKS\s*=\s*512/);
assert.match(app, /response\.body\.getReader\(\)/);
assert.match(app, /await reader\.cancel\(\)/);
assert.equal((app.match(/chunks.length >= MAX_RESPONSE_CHUNKS/g) || []).length, 2);
assert.doesNotMatch(app, /response\.arrayBuffer\(\)/);
assert.match(app, /boundedList\(data, MAX_STREAM_DESCRIPTORS/);
assert.match(app, /boundedList\(data, MAX_DATA_STREAM_DESCRIPTORS/);
assert.match(app, /boundedList\(chunks, 8/);

assert.match(nativeHost, /#\[serde\(deny_unknown_fields\)\]/);
assert.match(nativeHost, /fn valid_crawler_ui_message/);
assert.match(nativeHost, /fn valid_ui_message/);
assert.match(nativeHost, /NEXT_CRAWL_RUN_ID/);
assert.match(nativeHost, /record_for_run\(/);
assert.match(nativeHost, /failure_history::FailureKind::WasmTrap/);
assert.match(nativeHost, /failure_history::FailureKind::Panic/);
assert.match(nativeHost, /CrawlerRunningGuard/);
assert.match(nativeHost, /run_start":true/);
assert.match(nativeHost, /payload\.len\(\) > 16 \* 1024/);
assert.match(nativeHost, /BoundsViolation, 2/);
assert.match(nativeHost, /BoundsViolation, 3/);

assert.match(history, /CRITICAL_CAPACITY:\s*usize\s*=\s*32/);
assert.match(history, /NORMAL_CAPACITY:\s*usize\s*=\s*256/);
assert.match(history, /compare_exchange\(/);
assert.match(history, /dropped_critical/);
assert.match(history, /snapshot_latest/);
assert.match(history, /latest_batch_prioritizes_reserved_critical_faults/);

assert.match(utility, /id="run-history"/);
assert.match(utility, /MAX_RESULT_CARDS\s*=\s*200/);
assert.match(utility, /MAX_HISTORY_ROWS\s*=\s*64/);
assert.match(utility, /seenDiagnosticSequences/);
assert.match(utility, /event\.run_start === true/);
assert.match(utility, /String\(event\.run_id\)/);

assert.match(docs, /32 reserved critical slots/);
assert.match(docs, /Wasmtime trap\/fuel errors/);
assert.match(docs, /512 response fragments/);

console.log("Crawler run-history and hostile-signal boundary checks passed.");

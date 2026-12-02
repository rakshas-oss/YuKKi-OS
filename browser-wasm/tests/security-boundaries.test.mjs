import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const read = async (relative) =>
  readFile(new URL(relative, import.meta.url), "utf8");

const app = await read("../app.js");
const nativeHost = await read("../../browser-runtime/src/main.rs");
const history = await read("../../browser-runtime/src/run_history.rs");
const utility = await read("../../browser-runtime/assets/crawler.html");
const crawlerGuest = await read("../../crawler-wasm/src/lib.rs");

assert.match(app, /MAX_GATEWAY_RESPONSE_BYTES\s*=\s*10\s*\*\s*1024\s*\*\s*1024/);
assert.match(app, /MAX_RESPONSE_CHUNKS\s*=\s*512/);
assert.match(app, /MAX_BROWSER_STREAMS\s*=\s*128/);
assert.match(app, /response\.body\.getReader\(\)/);
assert.match(app, /await reader\.cancel\(\)/);
assert.doesNotMatch(app, /await response\.text\(\)/);
assert.match(app, /readBoundedResponseBytes\(response, 4 \* 1024 \* 1024/);
assert.match(app, /range\.records\.length\s*>\s*limit/);
assert.match(app, /chunks\.length\s*>\s*limit/);
assert.match(app, /chunks\.length\s*>\s*8/);

assert.match(nativeHost, /#\[serde\(deny_unknown_fields\)\]/);
assert.match(nativeHost, /fn valid_crawler_ui_message/);
assert.match(nativeHost, /fn valid_ui_message/);
assert.match(nativeHost, /Duration::from_millis\(250\)/);
assert.match(nativeHost, /title\.truncate\(boundary\)/);
assert.match(nativeHost, /"run_start":true/);
assert.match(nativeHost, /NEXT_CRAWL_RUN_ID/);
assert.match(nativeHost, /CrawlerRunningGuard/);
assert.match(nativeHost, /DiagnosticKind::NativePanic/);
assert.match(nativeHost, /DiagnosticKind::WasmTrap/);
assert.match(nativeHost, /links\.truncate\(8\)/);
assert.match(nativeHost, /truncate_utf8\(value, 1024\)/);
assert.match(nativeHost, /payload\.len\(\) > 16 \* 1024/);

assert.match(history, /CRITICAL_CAPACITY:\s*usize\s*=\s*32/);
assert.match(history, /NORMAL_CAPACITY:\s*usize\s*=\s*256/);
assert.match(history, /MAX_DRAIN_BATCH:\s*usize\s*=\s*64/);
assert.match(history, /MAX_QUEUE_RETRIES:\s*usize\s*=\s*16/);
assert.match(history, /AtomicUsize/);
assert.match(history, /dropped_critical/);
assert.match(history, /dropped_normal/);

assert.match(utility, /MAX_RESULT_CARDS\s*=\s*200/);
assert.match(utility, /MAX_HISTORY_ROWS\s*=\s*64/);
assert.match(utility, /String\(event\.run_id\)/);
assert.match(utility, /incomingRunId !== activeRunId/);
assert.match(utility, /event\.run_start !== true/);
assert.match(utility, /event\.kind === "diagnostics"/);
assert.match(crawlerGuest, /core::arch::wasm32::unreachable\(\)/);
assert.doesNotMatch(crawlerGuest, /loop\s*\{\s*core::hint::spin_loop/);

console.log("Crawler/browser security boundary contract passed.");

"""Execute bundled JS against a synthetic Java bridge, never a device."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess

import pytest

from fxapk.dynamic.cryptohook import normalize_credential_event
from fxapk.dynamic.cryptohook import normalize_sqlcipher_event


def test_okhttp_observer_never_consumes_request_body():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js required for synthetic Java bridge execution")
    hook = Path(__file__).parents[1] / "fxapk/dynamic/frida_js/okhttp_hook.js"
    harness = r"""
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const events = [], execute = {};
let bodyReads = 0, originals = 0, fail = false;
const sentinel = new Error('synthetic original failure');
const request = {
  url: () => ({toString: () => 'https://backend.example.test/'}),
  method: () => 'POST',
  headers: () => ({size: () => 0}),
  body: () => { bodyReads++; throw new Error('body must not be inspected'); }
};
const receiver = {
  request: () => request,
  execute: () => { originals++; if(fail) throw sentinel; return 'original-result'; }
};
vm.runInNewContext(fs.readFileSync(process.argv[1], 'utf8'), {
  Java: {perform: f => f(), use: name => {
    if (name === 'okhttp3.RealCall') return {execute};
    throw new Error('unsupported synthetic class');
  }},
  send: e => events.push(e), console: {log: () => {}}, Date
});
for (let i=0; i<1501; i++) {
  assert.equal(execute.implementation.call(receiver), 'original-result');
}
fail = true;
assert.throws(() => execute.implementation.call(receiver), e => e === sentinel);
assert.equal(originals, 1502);
assert.equal(bodyReads, 0);
const observations = events.filter(e => e.type === 'apkscan-credential');
assert.equal(observations.length, 1500);
for (const event of observations) {
  assert.equal(event.body, null);
  assert.equal(event.body_capture_status, 'not_read_non_interference');
}
process.stdout.write(JSON.stringify(observations[0]));
"""
    completed = subprocess.run(
        [node, "-e", harness, str(hook)], capture_output=True, text=True,
        timeout=10, check=True,
    )
    normalized = normalize_credential_event(json.loads(completed.stdout))
    assert normalized is not None
    assert normalized["body_capture_status"] == "not_read_non_interference"
    assert normalized["body"] == ""


def test_sqlcipher_observer_never_executes_sql_or_changes_original_return_and_error():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js required for synthetic Java bridge execution")
    hook = Path(__file__).parents[1] / "fxapk/dynamic/frida_js/sqlcipher_hook.js"
    harness = r"""
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const events = [], sentinel = new Error('synthetic open failure');
let sqlCalls = 0, originals = 0, fail = false;
const database = new Proxy({}, {
  get: (_target, property) => {
    sqlCalls++;
    throw new Error('database access forbidden: ' + String(property));
  },
  set: (_target, property) => {
    sqlCalls++;
    throw new Error('database write forbidden: ' + String(property));
  }
});
const javaClasses = [];
function open() { originals++; if (fail) throw sentinel; return database; }
vm.runInNewContext(fs.readFileSync(process.argv[1], 'utf8'), {
  Java: {perform: f => f(), use: name => {
    javaClasses.push(name);
    if (name === 'net.sqlcipher.database.SQLiteDatabase') {
      return {openOrCreateDatabase: {overloads: [open]}};
    }
    throw new Error('unsupported synthetic class');
  }}, send: e => events.push(e), console: {log: () => {}}, Date
});
for (let i=0; i<201; i++) {
  assert.strictEqual(open.implementation('/synthetic/db-' + i + '.db', 'fixture-key'), database);
}
fail = true;
assert.throws(() => open.implementation('/synthetic/fail.db', 'fixture-key'), e => e === sentinel);
assert.equal(originals, 202);
assert.equal(sqlCalls, 0);
assert(!javaClasses.includes('java.io.File'));
const observations = events.filter(e => e.type === 'apkscan-sqlcipher');
assert.equal(observations.length, 200);
assert(observations.every(e => e.event === 'key_only' && e.plain_path === null &&
  e.export_status === 'not_attempted_non_interference'));
process.stdout.write(JSON.stringify(observations[0]));
"""
    completed = subprocess.run([node, "-e", harness, str(hook)], capture_output=True,
                               text=True, timeout=10, check=True)
    normalized = normalize_sqlcipher_event(json.loads(completed.stdout))
    assert normalized is not None
    assert normalized["export_status"] == "not_attempted_non_interference"
    assert normalized["plain_path"] == ""


def test_config_probes_hook_okhttp_interceptor_chain_for_async_enqueue():
    """coldstart/objstore 探针须优先挂 getResponseWithInterceptorChain($okhttp) 捕获异步 enqueue() 且不消费原 body。"""
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js required for synthetic Java bridge execution")
    repo = Path(__file__).parents[1]
    coldstart = repo / "fxapk/dynamic/frida_probes/coldstart-config-hook.js"
    objstore = repo / "fxapk/dynamic/frida_probes/objstore-config-hook.js"
    harness = r"""
const fs = require('fs'), vm = require('vm'), assert = require('assert');
function runProbe(filePath, className, chainMethod, url, opts) {
  opts = opts || {};
  const sent = [];
  let origChainCalls = 0, executeHooked = false, bodyConsumed = 0;
  const rawBytes = Array.from(Buffer.from('{"base_url":"https://origin.example.test/api"}', 'utf8'));
  const req = {
    url: () => ({ toString: () => url }),
    method: () => 'GET',
    headers: () => ({ size: () => 0 }),
    body: () => null,
  };
  const resp = {
    request: () => req,
    code: () => 200,
    headers: () => ({ size: () => 0 }),
    body: () => ({
      contentLength: () => rawBytes.length,
      string: () => { bodyConsumed++; throw new Error('body must not be consumed'); },
    }),
    peekBody: () => ({ bytes: () => rawBytes }),
  };
  const chainStub = { overload: () => chainStub, implementation: null };
  const execStub = {
    overload: () => execStub,
    set implementation(fn) { executeHooked = true; this._fn = fn; },
    get implementation() { return this._fn; },
  };
  const realCall = opts.executeOnly ? { execute: execStub } : { [chainMethod]: chainStub, execute: execStub };
  const activeStub = opts.executeOnly ? execStub : chainStub;
  const activeMethod = opts.executeOnly ? 'execute' : chainMethod;
  const receiver = {
    request: () => req,
    [activeMethod]: () => { origChainCalls++; return resp; },
    enqueue: callback => new Promise(resolve => {
      setImmediate(() => {
        const result = activeStub.implementation.call(receiver);
        callback.onResponse(receiver, result);
        resolve(result);
      });
    }),
  };
  if (!opts.executeOnly) {
    receiver.execute = () => { throw new Error('async enqueue does not invoke execute()'); };
  }
  const timers = [];
  const ctx = {
    Java: {
      perform: f => f(),
      use: name => {
        if (name === className) return realCall;
        if (name === 'okio.Buffer' && !opts.noOkioBuffer) return { $new: () => ({ readByteArray: () => [] }) };
        if (name === 'java.lang.String') return {
          $new: b => Buffer.from(b).toString('utf8'),
          $init: { overload: () => ({}) },
        };
        throw new Error('skip ' + name);
      },
    },
    Process: { getCurrentThreadId: () => 101 },
    send: (payload, buf) => sent.push({ payload, size: buf ? buf.byteLength : 0 }),
    console: { log: () => {} },
    setTimeout: fn => { timers.push(fn); return 1; },
    Date, Buffer, Uint8Array,
  };
  ctx.globalThis = ctx;
  vm.runInNewContext(fs.readFileSync(filePath, 'utf8'), ctx);
  assert.equal(executeHooked, Boolean(opts.executeOnly), 'execute() hook state mismatch');
  assert.equal(typeof activeStub.implementation, 'function');
  const delivered = [];
  return receiver.enqueue({
    onResponse: (_call, response) => { delivered.push(response); },
  }).then(got => {
    assert.strictEqual(got, resp);
    assert.equal(delivered.length, 1);
    assert.strictEqual(delivered[0], resp);
    assert.equal(origChainCalls, 1);
    assert.equal(bodyConsumed, 0);
    const bodyEvents = sent.filter(e => e.payload && e.payload.type === 'fxapk-config-body-v1');
    assert.equal(bodyEvents.length, 1);
    assert.equal(bodyEvents[0].payload.source_url, url);
    assert.equal(bodyEvents[0].payload.body_complete, true);
    assert.equal(bodyEvents[0].size, rawBytes.length);
  });
}
Promise.all([
  runProbe(process.argv[1], 'okhttp3.internal.connection.RealCall', 'getResponseWithInterceptorChain$okhttp', 'https://cfg.example.test/bootstrap'),
  runProbe(process.argv[1], 'okhttp3.RealCall', 'getResponseWithInterceptorChain', 'https://cfg3.example.test/bootstrap', { noOkioBuffer: true }),
  runProbe(process.argv[1], 'okhttp3.RealCall', 'execute', 'https://cfg-fallback.example.test/bootstrap', { executeOnly: true, noOkioBuffer: true }),
  runProbe(process.argv[2], 'okhttp3.internal.connection.RealCall', 'getResponseWithInterceptorChain$okhttp', 'https://bucket01.oss-accelerate.aliyuncs.com/cfg.json'), // leak-scan: allow 合成对象存储后缀测试夹具
  runProbe(process.argv[2], 'okhttp3.RealCall', 'getResponseWithInterceptorChain', 'https://bucket02.gz.bcebos.com/cfg.json'), // leak-scan: allow 合成对象存储后缀测试夹具
  runProbe(process.argv[2], 'okhttp3.RealCall', 'execute', 'https://bucket03.oss-accelerate.aliyuncs.com/cfg.json', { executeOnly: true }), // leak-scan: allow 合成对象存储后缀测试夹具
]).catch(err => { console.error(err); process.exit(1); });
"""
    subprocess.run(
        [node, "-e", harness, str(coldstart), str(objstore)],
        capture_output=True, text=True, timeout=10, check=True,
    )


def test_config_probes_isolate_reentrancy_per_thread():
    """两份配置探针必须按线程 ID 计数防重入：线程 A 重入被抑制，线程 B 并发观测不被丢弃。"""
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js required for synthetic Java bridge execution")
    repo = Path(__file__).parents[1]
    coldstart = repo / "fxapk/dynamic/frida_probes/coldstart-config-hook.js"
    objstore = repo / "fxapk/dynamic/frida_probes/objstore-config-hook.js"
    harness = r"""
const fs = require('fs'), vm = require('vm'), assert = require('assert');
// 1) objstore: thread 101 inside OkHttp peekBody suppresses thread 101 String.$init recursion
//    while still capturing concurrent thread 202 String.$init config text.
{
  let currentTid = 101;
  const logs = [], sent = [];
  const initOverload = {};
  const chainStub = { overload: () => chainStub, implementation: null };
  const threadABytes = Array.from(Buffer.from('{"base_url":"https://reentrant-a.example.test"}', 'utf8'));
  const threadBBytes = Array.from(Buffer.from('{"base_url":"https://concurrent-b.example.test"}', 'utf8'));
  const bodyBytes = Array.from(Buffer.from('{"base_url":"https://origin-a.example.test"}', 'utf8'));
  const req = {
    url: () => ({ toString: () => 'https://bucket01.oss-accelerate.aliyuncs.com/a.json' }), // leak-scan: allow 合成对象存储后缀测试夹具
    method: () => 'GET',
    headers: () => ({ size: () => 0 }),
    body: () => null,
  };
  const resp = {
    request: () => req,
    code: () => 200,
    headers: () => ({ size: () => 0 }),
    body: () => ({ contentLength: () => bodyBytes.length }),
    peekBody: () => {
      // Simulate re-entrant String.$init on thread 101 (must be suppressed)
      initOverload.implementation.call({ $init: () => {} }, threadABytes);
      // Simulate concurrent String.$init on thread 202 (must be captured!)
      currentTid = 202;
      initOverload.implementation.call({ $init: () => {} }, threadBBytes);
      currentTid = 101;
      return { bytes: () => bodyBytes };
    },
  };
  const ctx = {
    Java: {
      perform: f => f(),
      use: name => {
        if (name === 'okhttp3.internal.connection.RealCall') return { 'getResponseWithInterceptorChain$okhttp': chainStub };
        if (name === 'java.lang.String') return {
          $new: b => Buffer.from(b).toString('utf8'),
          $init: { overload: sig => (sig === '[B' ? initOverload : {}) },
        };
        throw new Error('skip ' + name);
      },
    },
    Process: { getCurrentThreadId: () => currentTid },
    send: (p, b) => sent.push(p),
    console: { log: msg => logs.push(String(msg)) },
    setTimeout: () => 1,
    Date, Buffer, Uint8Array,
  };
  ctx.globalThis = ctx;
  vm.runInNewContext(fs.readFileSync(process.argv[2], 'utf8'), ctx);
  chainStub.implementation.call({ request: () => req, 'getResponseWithInterceptorChain$okhttp': () => resp });
  const joined = logs.join('\n');
  assert(!joined.includes('reentrant-a.example.test'), 'same-thread re-entrant String.<init> must be suppressed');
  assert(joined.includes('concurrent-b.example.test'), 'concurrent thread 202 String.<init> must not be dropped');
  assert(joined.includes('origin-a.example.test'), 'thread 101 OkHttp response must still be captured');
  // After leaving hook on thread 101, subsequent thread 101 String.<init> must work again.
  const afterBytes = Array.from(Buffer.from('{"base_url":"https://after-a.example.test"}', 'utf8'));
  initOverload.implementation.call({ $init: () => {} }, afterBytes);
  assert(logs.join('\n').includes('after-a.example.test'), 'thread 101 hook depth must return to 0');
}
// 2) coldstart: same-thread re-entrant OkHttp call is suppressed while thread 202 concurrent call is emitted.
{
  let currentTid = 101;
  const sent = [];
  const chainStub = { overload: () => chainStub, implementation: null };
  function makeCall(url, bodyText, onPeek) {
    const raw = Array.from(Buffer.from(bodyText, 'utf8'));
    const req = { url: () => ({ toString: () => url }), method: () => 'GET', headers: () => ({ size: () => 0 }), body: () => null };
    const resp = {
      request: () => req, code: () => 200, headers: () => ({ size: () => 0 }),
      body: () => ({ contentLength: () => raw.length }),
      peekBody: () => { if (onPeek) onPeek(); return { bytes: () => raw }; },
    };
    return { request: () => req, 'getResponseWithInterceptorChain$okhttp': () => resp };
  }
  const reentrantCall = makeCall('https://reentrant.example.test/r', '{"base_url":"https://r.example.test"}');
  const concurrentCall = makeCall('https://concurrent.example.test/b', '{"base_url":"https://b.example.test"}');
  const outerCall = makeCall('https://outer.example.test/a', '{"base_url":"https://a.example.test"}', () => {
    chainStub.implementation.call(reentrantCall);
    currentTid = 202;
    chainStub.implementation.call(concurrentCall);
    currentTid = 101;
  });
  const ctx = {
    Java: {
      perform: f => f(),
      use: name => {
        if (name === 'okhttp3.internal.connection.RealCall') return { 'getResponseWithInterceptorChain$okhttp': chainStub };
        if (name === 'okio.Buffer') return { $new: () => ({ readByteArray: () => [] }) };
        if (name === 'java.lang.String') return { $new: b => Buffer.from(b).toString('utf8') };
        throw new Error('skip ' + name);
      },
    },
    Process: { getCurrentThreadId: () => currentTid },
    send: p => sent.push(p),
    console: { log: () => {} },
    setTimeout: () => 1,
    Date, Buffer, Uint8Array,
  };
  ctx.globalThis = ctx;
  vm.runInNewContext(fs.readFileSync(process.argv[1], 'utf8'), ctx);
  chainStub.implementation.call(outerCall);
  const urls = sent.filter(e => e.type === 'fxapk-config-body-v1').map(e => e.source_url);
  assert(!urls.includes('https://reentrant.example.test/r'), 'same-thread re-entrant call must be suppressed');
  assert(urls.includes('https://concurrent.example.test/b'), 'concurrent thread 202 call must be captured');
  assert(urls.includes('https://outer.example.test/a'), 'outer thread 101 call must be captured');
}
"""
    subprocess.run(
        [node, "-e", harness, str(coldstart), str(objstore)],
        capture_output=True, text=True, timeout=10, check=True,
    )


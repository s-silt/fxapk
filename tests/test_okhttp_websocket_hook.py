"""C2：``okhttp_hook.js`` 的异步 ``enqueue`` 请求观察与 ``RealWebSocket`` 只读帧观察（合成 Java 桥，Node 执行）。"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess

import pytest

from fxapk.dynamic import cryptohook

HARNESS = r"""
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const sent = [];
const req = { url: () => ({ toString: () => 'https://api.example.test/order' }), method: () => 'POST',
              headers: () => ({ size: () => 0 }) };
function method() {
  const m = { overload: () => m, implementation: null, calls: [], call: function (self, arg) { m.calls.push(arg); return 'orig:' + arg; } };
  return m;
}
const realCall = { execute: method(), enqueue: method() };
const ws = { onReadMessage: method(), send: method() };
const overloads = {};
['onReadMessage', 'send'].forEach(name => {
  const byType = {};
  ws[name] = { overload: t => (byType[t] = byType[t] || method()) };
  overloads[name] = byType;
});
const ctx = {
  Java: { perform: f => f(), use: name => {
    if (name === 'okhttp3.RealCall') return realCall;
    if (name === 'okhttp3.internal.ws.RealWebSocket') return ws;
    throw new Error('skip ' + name);
  } },
  send: p => sent.push(p), console: { log: () => {} }, Date,
};
ctx.globalThis = ctx;
vm.runInNewContext(fs.readFileSync(process.argv[1], 'utf8'), ctx);
let enqueued = 0;
const call = { request: () => req, enqueue: cb => { enqueued++; return 'queued'; } };
assert.equal(realCall.enqueue.implementation.call(call, 'cb'), 'queued');
assert.equal(enqueued, 1);
const socket = { originalRequest: { value: { url: () => ({ toString: () => 'wss://ws.example.test/push' }) } } };
const inText = overloads.onReadMessage['java.lang.String'];
assert.equal(inText.implementation.call(socket, '{"addr":"T1"}'), 'orig:{"addr":"T1"}');
assert.deepEqual(inText.calls, ['{"addr":"T1"}']);
const outText = overloads.send['java.lang.String'];
outText.call = function () { return false; };
assert.equal(outText.implementation.call(socket, 'dropped'), false);
const outBin = overloads.send['okio.ByteString'];
const bs = { utf8: () => 'bin-frame' };
assert.equal(outBin.implementation.call(socket, bs), 'orig:' + bs);
process.stdout.write(JSON.stringify(sent));
"""


def test_enqueue_and_websocket_frames_are_observed_without_interference() -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js required for synthetic Java bridge execution")
    hook = Path(__file__).parents[1] / "fxapk/dynamic/frida_js/okhttp_hook.js"
    out = subprocess.run([node, "-e", HARNESS, str(hook)], capture_output=True, text=True, timeout=10, check=True)
    sent = json.loads(out.stdout)
    requests = [p for p in sent if p.get("source") == "okhttp"]
    assert [p["where"] for p in requests] == ["okhttp3.RealCall.enqueue"]
    frames = [cryptohook.normalize_credential_event(p) for p in sent if p.get("source") == "okhttp-websocket"]
    assert [(f["direction"], f["opcode"], f["body"]) for f in frames if f] == [
        ("in", "text", '{"addr":"T1"}'), ("out", "binary", "bin-frame"),
    ]
    assert all(f and f["url"] == "wss://ws.example.test/push" for f in frames)

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { createHash } from "node:crypto";
import os from "node:os";
import path from "node:path";
import { resolveDshNodeRuntime } from "../src/agent/dsh-node-runtime.ts";
import { _bootstrapForTest, _setBootstrapDepsForTest, _resetRegisterForTest, _resetRoutedForTest, _setSpawnForTest, _stateRespawnForTest, verifyAttachAndRecover } from "../src/agent/dsh-native.ts";

const roots: string[] = [];
function bundle(machine = 0x8664): { script: string; exe: string } {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "bili-dsh-node-"));
    roots.push(root);
    const script = path.join(root, "dist", "index.js");
    const exe = path.join(root, "runtime", "win32-x64", "node", "node.exe");
    fs.mkdirSync(path.dirname(script), { recursive: true });
    fs.mkdirSync(path.dirname(exe), { recursive: true });
    fs.writeFileSync(script, "");
    const pe = Buffer.alloc(256);
    pe.write("MZ");
    pe.writeUInt32LE(128, 0x3c);
    pe.write("PE\0\0", 128, "binary");
    pe.writeUInt16LE(machine, 132);
    pe.writeUInt16LE(0x20b, 152);
    fs.writeFileSync(exe, pe);
    return { script, exe };
}
test.afterEach(() => {
    _setBootstrapDepsForTest();
    _setSpawnForTest();
    _resetRoutedForTest();
    _resetRegisterForTest(undefined);
    for (const root of roots.splice(0)) fs.rmSync(root, { recursive: true, force: true });
});

const version = () => "v22.23.5";
const digest = (exe: string) => createHash("sha256").update(fs.readFileSync(exe)).digest("hex");

test("default bundled digest is pinned, not silently skipped", () => {
    const { script } = bundle();
    assert.throws(() => resolveDshNodeRuntime(script, {}, "win32", { probeVersion: version }), /SHA-256/);
});

test("installed bundle chooses its own validated Windows x64 Node, not PATH Node", () => {
    const { script, exe } = bundle();
    assert.equal(resolveDshNodeRuntime(script, { PATH: "C:/old-node-21" }, "win32", { probeVersion: version, expectedSha256: digest(exe) }), exe);
});

test("an explicit BILLION_CONTEXT_NODE takes priority over the bundle", () => {
    const { script } = bundle();
    const explicit = path.join(path.dirname(script), "chosen-node.exe");
    fs.writeFileSync(explicit, "user override");
    assert.equal(resolveDshNodeRuntime(script, { BILLION_CONTEXT_NODE: explicit }, "win32", { probeVersion: () => { throw Error("bundle must not be probed"); } }), explicit);
});

test("missing explicit override rejects instead of falling through", () => {
    const { script } = bundle();
    assert.throws(() => resolveDshNodeRuntime(script, { BILLION_CONTEXT_NODE: path.join(path.dirname(script), "missing.exe") }, "win32", { probeVersion: version }), /BILLION_CONTEXT_NODE/);
});

test("missing bundled Node fails closed, never falls back to PATH", () => {
    const { script, exe } = bundle();
    fs.unlinkSync(exe);
    assert.throws(() => resolveDshNodeRuntime(script, { PATH: "C:/old-node-21" }, "win32", { probeVersion: version }), /bundled Node/);
});

test("bundled Node rejects wrong PE architecture and wrong version", () => {
    const bad = bundle(0x14c);
    assert.throws(() => resolveDshNodeRuntime(bad.script, {}, "win32", { probeVersion: version }), /PE x64/);
    const good = bundle();
    assert.throws(() => resolveDshNodeRuntime(good.script, {}, "win32", { probeVersion: () => "v21.0.0", expectedSha256: digest(good.exe) }), /v22\.23\.5/);
});

test("optional expected digest rejects a mismatched bundle", () => {
    const { script } = bundle();
    assert.throws(() => resolveDshNodeRuntime(script, {}, "win32", { probeVersion: version, expectedSha256: "0".repeat(64) }), /SHA-256/);
});

test("other platforms leave runtime selection to the existing launcher", () => {
    const { script } = bundle();
    assert.equal(resolveDshNodeRuntime(script, {}, "linux", { probeVersion: () => { throw Error("should not probe"); } }), undefined);
});

test("DSH bootstrap passes bundled Node to the actual proxy-start dependency", async () => {
    const { script, exe } = bundle();
    const calls: Array<{ scriptPath?: string; nodeRuntime?: string }> = [];
    _setBootstrapDepsForTest({ platform: "win32", scriptPath: script, probeVersion: version, expectedSha256: digest(exe), ensureProxyRunning: async (_options, deps) => {
        assert.ok(deps);
        calls.push(deps);
        return { origin: "http://127.0.0.1:1234", port: 1234 };
    } });
    assert.equal(await _bootstrapForTest(), "http://127.0.0.1:1234");
    assert.deepEqual(calls, [{ scriptPath: script, nodeRuntime: exe }]);
});

test("DSH bootstrap honors explicit BILLION_CONTEXT_NODE even without the bundle", async () => {
    const { script, exe } = bundle();
    fs.unlinkSync(exe);
    const override = path.join(path.dirname(script), "chosen-node.exe");
    fs.writeFileSync(override, "explicit user runtime");
    const previous = process.env.BILLION_CONTEXT_NODE;
    let selected: string | undefined;
    try {
        process.env.BILLION_CONTEXT_NODE = override;
        _setBootstrapDepsForTest({ platform: "win32", scriptPath: script, probeVersion: () => { throw Error("bundle must not be probed"); }, ensureProxyRunning: async (_opts, deps) => {
            selected = deps?.nodeRuntime;
            return { origin: "http://127.0.0.1:1234", port: 1234 };
        } });
        assert.equal(await _bootstrapForTest(), "http://127.0.0.1:1234");
        assert.equal(selected, override);
    } finally {
        if (previous === undefined) delete process.env.BILLION_CONTEXT_NODE;
        else process.env.BILLION_CONTEXT_NODE = previous;
    }
});

test("dead attach spawn fallback uses the same validated bundled runtime", async () => {
    const { script, exe } = bundle();
    const previousGrace = process.env.BILI_ATTACH_EVIDENCE_GRACE_MS;
    const previousAttach = process.env.BILLION_CONTEXT_ATTACH;
    const previousProxy = process.env.BILLION_CONTEXT_PROXY;
    const previousNative = process.env.BILLION_CONTEXT_NATIVE;
    let chosen: string | undefined;
    try {
        process.env.BILI_ATTACH_EVIDENCE_GRACE_MS = "1";
        delete process.env.BILLION_CONTEXT_ATTACH;
        delete process.env.BILLION_CONTEXT_PROXY;
        _resetRegisterForTest(undefined);
        _setBootstrapDepsForTest({ platform: "win32", scriptPath: script, probeVersion: version, expectedSha256: digest(exe), ensureProxyRunning: async (_opts, deps) => {
            chosen = deps?.nodeRuntime;
            return { origin: "http://127.0.0.1:1234", port: 1234 };
        } });
        assert.equal(await verifyAttachAndRecover("http://127.0.0.1:1"), "http://127.0.0.1:1234");
        assert.equal(chosen, exe);
        assert.ok(_stateRespawnForTest());
    } finally {
        if (previousGrace === undefined) delete process.env.BILI_ATTACH_EVIDENCE_GRACE_MS;
        else process.env.BILI_ATTACH_EVIDENCE_GRACE_MS = previousGrace;
        if (previousAttach === undefined) delete process.env.BILLION_CONTEXT_ATTACH;
        else process.env.BILLION_CONTEXT_ATTACH = previousAttach;
        if (previousProxy === undefined) delete process.env.BILLION_CONTEXT_PROXY;
        else process.env.BILLION_CONTEXT_PROXY = previousProxy;
        if (previousNative === undefined) delete process.env.BILLION_CONTEXT_NATIVE;
        else process.env.BILLION_CONTEXT_NATIVE = previousNative;
    }
});

test("non-Windows bootstrap does not pass a nodeRuntime override", async () => {
    const { script } = bundle();
    let selected: string | undefined;
    _setBootstrapDepsForTest({ platform: "linux", scriptPath: script, ensureProxyRunning: async (_opts, deps) => {
        selected = deps?.nodeRuntime;
        return { origin: "http://127.0.0.1:1234", port: 1234 };
    } });
    assert.equal(await _bootstrapForTest(), "http://127.0.0.1:1234");
    assert.equal(selected, undefined);
});

test("DSH bootstrap rejects a missing bundle before starting a proxy", async () => {
    const { script, exe } = bundle();
    fs.unlinkSync(exe);
    let called = false;
    _setBootstrapDepsForTest({ platform: "win32", scriptPath: script, probeVersion: version, ensureProxyRunning: async () => {
        called = true;
        return { origin: "http://127.0.0.1:1234", port: 1234 };
    } });
    assert.equal(await _bootstrapForTest(), undefined);
    assert.equal(called, false);
});

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { isOfflineDshProxyChild, main } from "../src/cli.ts";

test("CLI guards background watchers and web actions independently of config defaults", () => {
    const source = readFileSync(new URL("../src/cli.ts", import.meta.url), "utf8");
    assert.match(source, /const offlineDsh = isOfflineDshProxyChild\(process\.platform, process\.arch, process\.env\.BILI_LAUNCHER_LANE\)/);
    assert.match(source, /if \(opts\.autoUpdate && !offlineDsh\)\s*\{\s*startAutoUpdate\(updateOpts\)/);
    assert.match(source, /if \(!offlineDsh\) registerUpdateActions\(updateOpts\)/);
    assert.match(source, /if \(opts\.advisoryCheck && !offlineDsh\)\s*\{\s*startAdvisoryWatcher\(/);
    assert.match(source, /if \(opts\.releaseNotesCheck && !offlineDsh\)\s*\{\s*startReleaseNotesWatcher\(/);
    assert.match(source, /if \(!offlineDsh\) startRemoteNoticesWatcher\(/);
});

test("CLI refuses explicit update commands in the offline child before their network paths", () => {
    const source = readFileSync(new URL("../src/cli.ts", import.meta.url), "utf8");
    assert.match(source, /if \(command === "update" \|\| command === "doctor" \|\| \(command === "plugin" && pluginAction === "update"\)\)\s*\{\s*if \(isOfflineDshProxyChild\(process\.platform, process\.arch, process\.env\.BILI_LAUNCHER_LANE\)\)/);
});

test("offline Windows x64 DSH child refuses manual update and registry audit commands", async () => {
    const originalPlatform = Object.getOwnPropertyDescriptor(process, "platform")!;
    const originalArch = Object.getOwnPropertyDescriptor(process, "arch")!;
    const originalArgv = process.argv;
    const originalLane = process.env.BILI_LAUNCHER_LANE;
    const originalConfig = process.env.BILI_CONFIG_FILE;
    const originalExitCode = process.exitCode;
    const originalError = console.error;
    const errors: string[] = [];
    try {
        Object.defineProperty(process, "platform", { configurable: true, value: "win32" });
        Object.defineProperty(process, "arch", { configurable: true, value: "x64" });
        process.env.BILI_LAUNCHER_LANE = "dsh";
        delete process.env.BILI_CONFIG_FILE;
        console.error = (...args) => { errors.push(args.join(" ")); };
        for (const args of [["update"], ["plugin", "update"], ["doctor"]]) {
            process.argv = [originalArgv[0]!, originalArgv[1]!, ...args];
            process.exitCode = 0;
            await main();
            assert.equal(process.exitCode, 2, args.join(" "));
            assert.match(errors.at(-1) ?? "", /update checks are disabled/);
        }
    } finally {
        Object.defineProperty(process, "platform", originalPlatform);
        Object.defineProperty(process, "arch", originalArch);
        process.argv = originalArgv;
        if (originalLane === undefined) delete process.env.BILI_LAUNCHER_LANE;
        else process.env.BILI_LAUNCHER_LANE = originalLane;
        if (originalConfig === undefined) delete process.env.BILI_CONFIG_FILE;
        else process.env.BILI_CONFIG_FILE = originalConfig;
        process.exitCode = originalExitCode;
        console.error = originalError;
    }
});

test("Windows x64 DSH proxy child suppresses remote update lanes", () => {
    assert.equal(isOfflineDshProxyChild("win32", "x64", "dsh"), true);
});

test("other platforms, architectures, and launcher lanes retain normal update behavior", () => {
    for (const [platform, arch, lane] of [
        ["linux", "x64", "dsh"],
        ["win32", "arm64", "dsh"],
        ["win32", "x64", "pi"],
        ["win32", "x64", ""],
        ["win32", "x64", "DSH"],
    ]) {
        assert.equal(isOfflineDshProxyChild(platform, arch, lane), false, `${platform}/${arch}/${lane}`);
    }
});

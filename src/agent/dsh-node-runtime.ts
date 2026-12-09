// DSH's Windows x64 native plugin owns its proxy's Node choice. Other lanes
// continue using the launcher's existing runtime discovery unchanged.
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const BUNDLED_NODE_VERSION = "v22.23.5";
// SHA-256 of official Node v22.23.5 win-x64 node.exe (not the ZIP digest).
const BUNDLED_NODE_SHA256 = "247e9693d316da9857e44990e5e11709f596f18112251b8026ec6eed80bdf38a";

type Checks = {
    probeVersion?: (exe: string) => string | undefined;
    // Tests may inject a fixture digest; production always pins the release.
    expectedSha256?: string;
    arch?: string;
};

function probeVersion(exe: string): string | undefined {
    try {
        return execFileSync(exe, ["--version"], { encoding: "utf8", timeout: 3000, maxBuffer: 1024, windowsHide: true }).trim();
    } catch {
        return undefined;
    }
}

function isPeX64(exe: string): boolean {
    let fd: number | undefined;
    try {
        fd = fs.openSync(exe, "r");
        const header = Buffer.alloc(64);
        if (fs.readSync(fd, header, 0, header.length, 0) !== header.length || header.toString("ascii", 0, 2) !== "MZ") return false;
        const peOffset = header.readUInt32LE(0x3c);
        // A PE header must fit inside the file; do not chase an arbitrary offset.
        if (peOffset < 64 || peOffset > fs.fstatSync(fd).size - 26) return false;
        const pe = Buffer.alloc(26);
        if (fs.readSync(fd, pe, 0, pe.length, peOffset) !== pe.length) return false;
        return pe.toString("binary", 0, 4) === "PE\0\0"
            && pe.readUInt16LE(4) === 0x8664 // IMAGE_FILE_MACHINE_AMD64
            && pe.readUInt16LE(24) === 0x20b; // PE32+ optional header
    } catch {
        return false;
    } finally {
        if (fd !== undefined) fs.closeSync(fd);
    }
}

function sha256(exe: string): string {
    const hash = createHash("sha256");
    const fd = fs.openSync(exe, "r");
    try {
        const chunk = Buffer.allocUnsafe(64 * 1024);
        let length: number;
        while ((length = fs.readSync(fd, chunk, 0, chunk.length, null)) > 0) hash.update(chunk.subarray(0, length));
        return hash.digest("hex");
    } finally {
        fs.closeSync(fd);
    }
}

/** Undefined delegates to the old launcher on every non-Windows-x64 host. */
export function resolveDshNodeRuntime(
    scriptPath: string,
    env: NodeJS.ProcessEnv = process.env,
    platform: NodeJS.Platform = process.platform,
    checks: Checks = {},
): string | undefined {
    if (platform !== "win32" || (checks.arch ?? process.arch) !== "x64") return undefined;
    const override = env.BILLION_CONTEXT_NODE?.trim();
    if (override) {
        if (!fs.existsSync(override)) throw new Error(`BILLION_CONTEXT_NODE does not exist: ${override}`);
        return override; // existing explicit-override semantics: user's choice wins
    }
    // nativeProxyScriptPath() locates <package>/dist/index.js from this
    // module's install location, never cwd or the host DSH executable.
    const exe = path.join(path.dirname(path.dirname(scriptPath)), "runtime", "win32-x64", "node", "node.exe");
    if (!fs.existsSync(exe)) throw new Error(`bundled Node missing: ${exe}`);
    if (!isPeX64(exe)) throw new Error(`bundled Node is not PE x64: ${exe}`);
    const expected = checks.expectedSha256 ?? BUNDLED_NODE_SHA256;
    if (!/^[a-f0-9]{64}$/i.test(expected) || sha256(exe) !== expected.toLowerCase()) {
        throw new Error(`bundled Node SHA-256 mismatch: ${exe}`);
    }
    const version = (checks.probeVersion ?? probeVersion)(exe);
    if (version !== BUNDLED_NODE_VERSION) throw new Error(`bundled Node requires ${BUNDLED_NODE_VERSION}, got ${version ?? "unavailable"}: ${exe}`);
    return exe;
}

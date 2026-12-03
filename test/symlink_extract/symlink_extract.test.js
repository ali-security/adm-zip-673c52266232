"use strict";

// CVE-2026-76845: sanitize() only checks that an entry's *textual* path stays
// under the extraction root. When the root already contains a symlink (left by
// an earlier extraction, or planted by another user in a shared directory),
// writing an entry such as "link/evil.txt" follows that symlink and lands outside
// the root; an entry whose own path is a symlink overwrites (and chmods) the file
// it points to. Every extraction path now refuses to write through a symlink
// that sits below the target directory.

const assert = require("assert");
const fs = require("fs");
const os = require("os");
const pth = require("path");
const rimraf = require("rimraf");
const Zip = require("../../adm-zip");
const Utils = require("../../util/utils");

const isWin = process.platform === "win32";
const IN_THE_WAY = /There is a file in the way/;

// Creating symlinks on Windows may need privileges; directory links fall back to
// junctions there (no privilege needed), file links skip when not permitted.
function trySymlink(target, path, type) {
    try {
        fs.symlinkSync(target, path, isWin && type === "dir" ? "junction" : type);
        return true;
    } catch (e) {
        if (e.code === "EPERM" || e.code === "EACCES" || e.code === "ENOSYS") return false;
        throw e;
    }
}

function archive(entries) {
    const zip = new Zip();
    entries.forEach(([name, content]) => zip.addFile(name, content === null ? null : Buffer.from(content)));
    return new Zip(zip.toBuffer());
}

describe("ADM-ZIP - symlinks inside the extraction target (CVE-2026-76845)", () => {
    let base, target, outside, victim;

    beforeEach(() => {
        base = fs.mkdtempSync(pth.join(os.tmpdir(), "adm-zip-symlink-"));
        target = pth.join(base, "target");
        outside = pth.join(base, "outside");
        victim = pth.join(outside, "victim.txt");
        fs.mkdirSync(target);
        fs.mkdirSync(outside);
        fs.writeFileSync(victim, "ORIGINAL");
    });

    afterEach(() => {
        // rimraf uses lstat and unlinks links/junctions without following them
        rimraf.sync(base);
    });

    // target/link -> outside
    function linkDir(name) {
        return trySymlink(outside, pth.join(target, name || "link"), "dir");
    }

    // target/victim.txt -> outside/victim.txt
    function linkFile() {
        return trySymlink(victim, pth.join(target, "victim.txt"), "file");
    }

    function assertOutsideUntouched() {
        assert.deepStrictEqual(fs.readdirSync(outside), ["victim.txt"]);
        assert.strictEqual(fs.readFileSync(victim, "utf8"), "ORIGINAL");
    }

    describe("extractAllTo()", () => {
        it("does not write a file through a symlinked directory", function () {
            if (!linkDir()) this.skip();
            const zip = archive([["link/evil.txt", "PWNED"]]);
            assert.throws(() => zip.extractAllTo(target, true), IN_THE_WAY);
            assertOutsideUntouched();
        });

        it("does not create a directory through a symlinked directory", function () {
            if (!linkDir()) this.skip();
            const zip = archive([["link/sub/", null]]);
            assert.throws(() => zip.extractAllTo(target, true), IN_THE_WAY);
            assertOutsideUntouched();
        });

        it("does not write through a symlink nested below a real directory", function () {
            fs.mkdirSync(pth.join(target, "real"));
            if (!trySymlink(outside, pth.join(target, "real", "link"), "dir")) this.skip();
            const zip = archive([["real/link/evil.txt", "PWNED"]]);
            assert.throws(() => zip.extractAllTo(target, true), IN_THE_WAY);
            assertOutsideUntouched();
        });

        it("does not overwrite the file a symlinked entry path points to", function () {
            if (!linkFile()) this.skip();
            const zip = archive([["victim.txt", "PWNED"]]);
            assert.throws(() => zip.extractAllTo(target, true), IN_THE_WAY);
            assertOutsideUntouched();
        });
    });

    describe("extractEntryTo()", () => {
        it("does not write a single file through a symlinked directory", function () {
            if (!linkDir()) this.skip();
            const zip = archive([["link/evil.txt", "PWNED"]]);
            assert.throws(() => zip.extractEntryTo("link/evil.txt", target, true, true), IN_THE_WAY);
            assertOutsideUntouched();
        });

        it("does not write through a symlinked directory named by outFileName", function () {
            if (!linkDir()) this.skip();
            const zip = archive([["evil.txt", "PWNED"]]);
            assert.throws(() => zip.extractEntryTo("evil.txt", target, true, true, false, "link/evil.txt"), IN_THE_WAY);
            assertOutsideUntouched();
        });

        it("does not overwrite the file a symlinked single-file target points to", function () {
            if (!linkFile()) this.skip();
            const zip = archive([["victim.txt", "PWNED"]]);
            assert.throws(() => zip.extractEntryTo("victim.txt", target, false, true), IN_THE_WAY);
            assertOutsideUntouched();
        });

        it("does not write the children of a folder entry through a symlinked directory", function () {
            if (!linkDir("pkg")) this.skip();
            const zip = archive([
                ["pkg/", null],
                ["pkg/evil.txt", "PWNED"]
            ]);
            assert.throws(() => zip.extractEntryTo("pkg/", target, true, true), IN_THE_WAY);
            assertOutsideUntouched();
        });

        it("does not overwrite through a symlink when a folder entry is flattened", function () {
            if (!linkFile()) this.skip();
            const zip = archive([
                ["pkg/", null],
                ["pkg/victim.txt", "PWNED"]
            ]);
            assert.throws(() => zip.extractEntryTo("pkg/", target, false, true), IN_THE_WAY);
            assertOutsideUntouched();
        });
    });

    describe("extractAllToAsync()", () => {
        it("does not write a file through a symlinked directory", async function () {
            if (!linkDir()) this.skip();
            const zip = archive([["link/evil.txt", "PWNED"]]);
            await assert.rejects(zip.extractAllToAsync(target, true), IN_THE_WAY);
            assertOutsideUntouched();
        });

        it("does not overwrite the file a symlinked entry path points to", async function () {
            if (!linkFile()) this.skip();
            const zip = archive([["victim.txt", "PWNED"]]);
            await assert.rejects(zip.extractAllToAsync(target, true), IN_THE_WAY);
            assertOutsideUntouched();
        });

        it("does not create a directory through a symlinked directory", async function () {
            if (!linkDir()) this.skip();
            const zip = archive([["link/sub/", null]]);
            await assert.rejects(zip.extractAllToAsync(target, true), /Unable to create folder/);
            assertOutsideUntouched();
        });
    });

    describe("legitimate extractions still work", () => {
        it("extracts into a target that is itself reached through a symlink", async function () {
            const viaLink = pth.join(base, "via-link");
            if (!trySymlink(target, viaLink, "dir")) this.skip();
            const zip = archive([
                ["dir/", null],
                ["dir/a.txt", "A"],
                ["b.txt", "B"]
            ]);
            zip.extractAllTo(viaLink, true);
            zip.extractEntryTo("b.txt", viaLink, false, true, false, "c.txt");
            await zip.extractAllToAsync(viaLink, true);
            assert.strictEqual(fs.readFileSync(pth.join(target, "dir", "a.txt"), "utf8"), "A");
            assert.strictEqual(fs.readFileSync(pth.join(target, "b.txt"), "utf8"), "B");
            assert.strictEqual(fs.readFileSync(pth.join(target, "c.txt"), "utf8"), "B");
        });

        it("overwrites regular files and reuses real directories already in the target", async () => {
            fs.mkdirSync(pth.join(target, "dir"));
            fs.writeFileSync(pth.join(target, "dir", "a.txt"), "old");
            const zip = archive([
                ["dir/", null],
                ["dir/a.txt", "A"]
            ]);
            zip.extractAllTo(target, true);
            assert.strictEqual(fs.readFileSync(pth.join(target, "dir", "a.txt"), "utf8"), "A");
            fs.writeFileSync(pth.join(target, "dir", "a.txt"), "old");
            await zip.extractAllToAsync(target, true);
            assert.strictEqual(fs.readFileSync(pth.join(target, "dir", "a.txt"), "utf8"), "A");
            fs.writeFileSync(pth.join(target, "dir", "a.txt"), "old");
            zip.extractEntryTo("dir/a.txt", target, true, true);
            assert.strictEqual(fs.readFileSync(pth.join(target, "dir", "a.txt"), "utf8"), "A");
        });
    });

    describe("Utils.assertPathSafe()", () => {
        it("rejects a symlinked component below the root", function () {
            if (!linkDir()) this.skip();
            const utils = new Utils();
            assert.throws(() => utils.assertPathSafe(target, pth.join(target, "link", "x", "y.txt")), IN_THE_WAY);
        });

        it("accepts the root itself, missing paths and paths outside the root", function () {
            if (!linkDir()) this.skip();
            const utils = new Utils();
            utils.assertPathSafe(target, target);
            utils.assertPathSafe(target, pth.join(target, "missing", "file.txt"));
            utils.assertPathSafe(pth.join(target, "link"), pth.join(target, "link", "file.txt"));
            utils.assertPathSafe(target, pth.join(base, "outside", "victim.txt"));
        });

        it("is a no-op for a custom fs without lstatSync", () => {
            const customFs = Object.assign({}, fs, { lstatSync: undefined });
            const utils = new Utils({ fs: customFs });
            utils.assertPathSafe(target, pth.join(target, "link", "file.txt"));
        });
    });
});

"use strict";

// GHSA-p634-w6r4-rjp2: a zip can declare the same entry name twice. adm-zip kept
// every entry in its entry list but only the last one in its name table, so
// getEntry()/readFile() (table) and extractAllTo() (list) could resolve one name
// to different content: an app that validates an entry via getEntry() before
// extracting could approve one file while different bytes land on disk.
// Archives with duplicate entry names are now rejected.

const assert = require("assert");
const fs = require("fs");
const os = require("os");
const pth = require("path");
const rimraf = require("rimraf");
const Zip = require("../../adm-zip");

// Build an archive holding two entries with the same name the way an attacker
// would: write two same-length names, then rename the second one in the raw
// bytes (local and central headers alike).
function craftDuplicate() {
    const zip = new Zip();
    zip.addFile("a.txt", Buffer.from("BENIGN content"));
    zip.addFile("b.txt", Buffer.from("EVIL!! content"));
    const buf = Buffer.from(zip.toBuffer());
    const from = Buffer.from("b.txt");
    const to = Buffer.from("a.txt");
    let renamed = 0;
    for (let pos = buf.indexOf(from); pos !== -1; pos = buf.indexOf(from, pos + from.length)) {
        to.copy(buf, pos);
        renamed++;
    }
    // one local header + one central header
    assert.strictEqual(renamed, 2);
    return buf;
}

describe("ADM-ZIP - duplicate entry names (GHSA-p634-w6r4-rjp2)", () => {
    let destination;

    beforeEach(() => {
        destination = fs.mkdtempSync(pth.join(os.tmpdir(), "adm-zip-dup-"));
    });

    afterEach(() => {
        rimraf.sync(destination);
    });

    it("rejects an archive declaring the same entry name twice", () => {
        const buf = craftDuplicate();
        assert.throws(() => new Zip(buf).getEntries(), /Duplicate entry name/);
        assert.throws(() => new Zip(buf, { readEntries: true }), /Duplicate entry name/);
    });

    it("getEntry/readFile cannot approve content that differs from what is extracted", () => {
        const buf = craftDuplicate();
        assert.throws(() => new Zip(buf).getEntry("a.txt"), /Duplicate entry name/);
        assert.throws(() => new Zip(buf).readFile("a.txt"), /Duplicate entry name/);
    });

    it("extractAllTo writes nothing for an archive with duplicate entry names", () => {
        const buf = craftDuplicate();
        assert.throws(() => new Zip(buf).extractAllTo(destination, true), /Duplicate entry name/);
        assert.deepStrictEqual(fs.readdirSync(destination), []);
    });

    it("extractAllToAsync rejects and writes nothing for an archive with duplicate entry names", async () => {
        const buf = craftDuplicate();
        await assert.rejects(new Zip(buf).extractAllToAsync(destination, true), /Duplicate entry name/);
        assert.deepStrictEqual(fs.readdirSync(destination), []);
    });

    it("does not treat Object.prototype member names as duplicates", () => {
        const names = ["constructor", "toString", "hasOwnProperty", "valueOf", "__proto__", "normal.txt"];
        const zip = new Zip();
        names.forEach((name) => zip.addFile(name, Buffer.from(name)));
        const reopened = new Zip(zip.toBuffer());
        assert.deepStrictEqual(
            reopened
                .getEntries()
                .map((e) => e.entryName)
                .sort(),
            names.slice().sort()
        );
        names.forEach((name) => assert.strictEqual(reopened.readFile(name).toString(), name));

        const plain = new Zip();
        plain.addFile("normal.txt", Buffer.from("N"));
        const plainReopened = new Zip(plain.toBuffer());
        assert.strictEqual(plainReopened.getEntry("toString"), null);
        assert.strictEqual(plainReopened.getEntry("constructor"), null);
    });

    it("still opens archives whose entry names are all distinct", () => {
        const zip = new Zip();
        zip.addFile("a.txt", Buffer.from("A"));
        zip.addFile("dir/a.txt", Buffer.from("B"));
        zip.addFile("A.txt", Buffer.from("C"));
        const reopened = new Zip(zip.toBuffer());
        assert.strictEqual(reopened.getEntries().length, 3);
        assert.strictEqual(reopened.readFile("a.txt").toString(), "A");
        assert.strictEqual(reopened.readFile("dir/a.txt").toString(), "B");
        assert.strictEqual(reopened.readFile("A.txt").toString(), "C");
    });
});

"use strict";

const { expect } = require("chai");
const fs = require("fs");
const os = require("os");
const pth = require("path");
const zlib = require("zlib");
const rimraf = require("rimraf");
const Zip = require("../adm-zip");
const Utils = require("../util/utils");

// Regression tests for CVE-2026-114103 (GHSA-c6fg-446q-cg94, GHSA-rcw4-f5rp-g42v):
// a DEFLATED entry must never inflate to more than its declared uncompressed size.
//  - The async read paths (getDataAsync, readFileAsync, readAsTextAsync,
//    extractAllToAsync) use the zlib streaming API, which ignores maxOutputLength,
//    so a tiny archive that lies about its size was decompressed without any limit.
//  - A declared size of 0 disabled the cap on the sync read paths as well.

const nodeMajor = +process.versions.node.split(".")[0] || 0;
const MAX_OUTPUT_EXCEEDED = /exceeds the declared uncompressed size/;

const u16 = (n) => {
    const b = Buffer.alloc(2);
    b.writeUInt16LE(n >>> 0);
    return b;
};
const u32 = (n) => {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(n >>> 0);
    return b;
};

// Build a single-entry DEFLATED zip holding `payload` (with its real crc) while the
// local and central headers declare `declaredSize` uncompressed bytes.
function craftZip(name, payload, declaredSize) {
    const fileName = Buffer.from(name);
    const content = zlib.deflateRawSync(payload);
    const crc = Utils.crc32(payload);
    const lfh = Buffer.concat([
        u32(0x04034b50),
        u16(20),
        u16(0),
        u16(8 /* DEFLATED */),
        u16(0),
        u16(0),
        u32(crc),
        u32(content.length),
        u32(declaredSize),
        u16(fileName.length),
        u16(0),
        fileName,
        content
    ]);
    const cd = Buffer.concat([
        u32(0x02014b50),
        u16(20),
        u16(20),
        u16(0),
        u16(8 /* DEFLATED */),
        u16(0),
        u16(0),
        u32(crc),
        u32(content.length),
        u32(declaredSize),
        u16(fileName.length),
        u16(0),
        u16(0),
        u16(0),
        u16(0),
        u32(0),
        u32(0),
        fileName
    ]);
    const eocd = Buffer.concat([u32(0x06054b50), u16(0), u16(0), u16(1), u16(1), u32(cd.length), u32(lfh.length), u16(0)]);
    return { zip: Buffer.concat([lfh, cd, eocd]), compressedSize: content.length };
}

// Record the inflate streams the inflater creates, so the tests can check that
// decompression is aborted as soon as the cap is crossed.
function spyInflateStreams() {
    const original = Object.getOwnPropertyDescriptor(zlib, "createInflateRaw");
    const streams = [];
    Object.defineProperty(zlib, "createInflateRaw", {
        configurable: true,
        enumerable: original.enumerable,
        writable: true,
        value: function () {
            const stream = original.value.apply(zlib, arguments);
            streams.push(stream);
            return stream;
        }
    });
    return {
        streams,
        restore: () => Object.defineProperty(zlib, "createInflateRaw", original)
    };
}

// Call `fn(cb)` and resolve once the callback fired, waiting a little longer to
// make sure it is not invoked a second time.
function collectCallbacks(fn, done, check) {
    const calls = [];
    fn(function () {
        calls.push(Array.prototype.slice.call(arguments));
        if (calls.length === 1) {
            setTimeout(() => {
                try {
                    check(calls);
                    done();
                } catch (e) {
                    done(e);
                }
            }, 50);
        }
    });
}

describe("inflater output cap - CVE-2026-114103", () => {
    // 8 MB of zeros deflates to ~8 KB; the archive declares far less.
    const BOMB = Buffer.alloc(8 * 1024 * 1024);
    const DECLARED = 1024;

    let spy;
    beforeEach(() => {
        spy = spyInflateStreams();
    });
    afterEach(() => {
        spy.restore();
    });

    const expectAborted = (compressedSize) => {
        expect(spy.streams.length, "inflate streams created").to.equal(1);
        const stream = spy.streams[0];
        expect(stream.destroyed, "inflate stream must be destroyed once the cap is crossed").to.equal(true);
        expect(stream.bytesWritten, "decompression must stop early instead of consuming the whole bomb").to.be.below(compressedSize);
    };

    describe("async read paths enforce the declared size", () => {
        [
            ["a lying non-zero size", DECLARED],
            ["a declared size of 0", 0]
        ].forEach(([label, declared]) => {
            it(`entry.getDataAsync() rejects a bomb with ${label}`, (done) => {
                const bomb = craftZip("bomb.bin", BOMB, declared);
                const zip = new Zip(bomb.zip);
                collectCallbacks(
                    (cb) => zip.getEntries()[0].getDataAsync(cb),
                    done,
                    (calls) => {
                        expect(calls.length, "callback must be invoked exactly once").to.equal(1);
                        const [data, err] = calls[0];
                        expect(String(err)).to.match(MAX_OUTPUT_EXCEEDED);
                        expect(Buffer.isBuffer(data)).to.equal(true);
                        expect(data.length, "no decompressed data may be handed back").to.equal(0);
                        expectAborted(bomb.compressedSize);
                    }
                );
            });

            it(`readFileAsync() rejects a bomb with ${label}`, (done) => {
                const bomb = craftZip("bomb.bin", BOMB, declared);
                const zip = new Zip(bomb.zip);
                collectCallbacks(
                    (cb) => zip.readFileAsync("bomb.bin", cb),
                    done,
                    (calls) => {
                        expect(calls.length, "callback must be invoked exactly once").to.equal(1);
                        const [data, err] = calls[0];
                        expect(String(err)).to.match(MAX_OUTPUT_EXCEEDED);
                        expect(data.length).to.equal(0);
                        expectAborted(bomb.compressedSize);
                    }
                );
            });

            it(`readAsTextAsync() rejects a bomb with ${label}`, (done) => {
                const bomb = craftZip("bomb.bin", BOMB, declared);
                const zip = new Zip(bomb.zip);
                collectCallbacks(
                    (cb) => zip.readAsTextAsync("bomb.bin", cb),
                    done,
                    (calls) => {
                        expect(calls.length, "callback must be invoked exactly once").to.equal(1);
                        const [data, err] = calls[0];
                        expect(String(err)).to.match(MAX_OUTPUT_EXCEEDED);
                        expect(data.length).to.equal(0);
                        expectAborted(bomb.compressedSize);
                    }
                );
            });

            it(`extractAllToAsync() rejects a bomb with ${label}`, (done) => {
                const target = pth.join(os.tmpdir(), "adm-zip-cve-2026-114103-" + process.pid + "-" + declared);
                const bomb = craftZip("bomb.bin", BOMB, declared);
                const zip = new Zip(bomb.zip);
                const finish = (err) => {
                    try {
                        expect(String(err)).to.match(MAX_OUTPUT_EXCEEDED);
                        expect(fs.existsSync(pth.join(target, "bomb.bin")), "bomb must not be written to disk").to.equal(false);
                        expectAborted(bomb.compressedSize);
                        rimraf.sync(target);
                        done();
                    } catch (e) {
                        rimraf.sync(target);
                        done(e);
                    }
                };
                zip.extractAllToAsync(target, true, false, finish);
            });
        });

        it("still inflates an entry whose size matches the declared size exactly", (done) => {
            const payload = Buffer.from("hello world ".repeat(10000)); // spans several zlib chunks
            const zip = new Zip(craftZip("exact.txt", payload, payload.length).zip);
            zip.getEntries()[0].getDataAsync((data, err) => {
                try {
                    expect(err).to.equal(undefined);
                    expect(data.equals(payload)).to.equal(true);
                    done();
                } catch (e) {
                    done(e);
                }
            });
        });

        it("still reads a legitimate DEFLATED entry via readFileAsync()", (done) => {
            const payload = Buffer.from("adm-zip ".repeat(20000));
            const writer = new Zip();
            writer.addFile("d.txt", payload);
            const zip = new Zip(writer.toBuffer());
            zip.readFileAsync("d.txt", (data, err) => {
                try {
                    expect(err).to.equal(undefined);
                    expect(data.equals(payload)).to.equal(true);
                    done();
                } catch (e) {
                    done(e);
                }
            });
        });

        it("still reads a genuinely empty DEFLATED entry (declared size 0)", (done) => {
            const zip = new Zip(craftZip("empty.txt", Buffer.alloc(0), 0).zip);
            zip.getEntries()[0].getDataAsync((data, err) => {
                try {
                    expect(err).to.equal(undefined);
                    expect(data.length).to.equal(0);
                    done();
                } catch (e) {
                    done(e);
                }
            });
        });
    });

    describe("sync read paths enforce the declared size when it is 0", () => {
        // The sync path relies on zlib's maxOutputLength, which the inflater only
        // passes on Node >= 15; the async cap above is enforced on every version.
        beforeEach(function () {
            if (nodeMajor < 15) this.skip();
        });

        it("entry.getData() rejects a bomb that declares a size of 0", () => {
            const zip = new Zip(craftZip("bomb.bin", BOMB, 0).zip);
            expect(() => zip.getEntries()[0].getData()).to.throw(RangeError);
        });

        it("readFile() rejects a bomb that declares a size of 0", () => {
            const zip = new Zip(craftZip("bomb.bin", BOMB, 0).zip);
            expect(() => zip.readFile("bomb.bin")).to.throw(RangeError);
        });

        it("readAsText() rejects a bomb that declares a size of 0", () => {
            const zip = new Zip(craftZip("bomb.bin", BOMB, 0).zip);
            expect(() => zip.readAsText("bomb.bin")).to.throw(RangeError);
        });

        it("test() reports a bomb that declares a size of 0 as invalid", () => {
            const zip = new Zip(craftZip("bomb.bin", BOMB, 0).zip);
            expect(zip.test()).to.equal(false);
        });
    });

    describe("sync read paths still accept legitimate entries", () => {
        it("reads a genuinely empty DEFLATED entry (declared size 0)", () => {
            const zip = new Zip(craftZip("empty.txt", Buffer.alloc(0), 0).zip);
            const data = zip.readFile("empty.txt");
            expect(Buffer.isBuffer(data)).to.equal(true);
            expect(data.length).to.equal(0);
        });

        it("reads an entry whose size matches the declared size exactly", () => {
            const payload = Buffer.from("hello world ".repeat(10000));
            const zip = new Zip(craftZip("exact.txt", payload, payload.length).zip);
            expect(zip.readFile("exact.txt").equals(payload)).to.equal(true);
        });
    });
});

require("sucrase/register/ts");

const test = require("node:test");
const assert = require("node:assert/strict");
const { resolveCertificateMode } = require("../src/lib/certificateMode.ts");

test("WEB direct TLS starts with the stored-certificate picker immediately", () => {
  // This is the original bug: auto is not an offered WEB option, but the
  // browser displays the first option while the conditional ref picker stays
  // hidden until the operator changes the select twice.
  assert.equal(resolveCertificateMode("webproxy", "tls", "auto"), "ref");
});

test("explicit certificate choices are preserved", () => {
  for (const mode of ["ref", "paste", "path"]) {
    assert.equal(resolveCertificateMode("webproxy", "tls", mode), mode);
  }
});

test("other cells retain their normal auto behavior", () => {
  assert.equal(resolveCertificateMode("webproxy", "cdn", "auto"), "auto");
  assert.equal(resolveCertificateMode("xray", "tls", "auto"), "auto");
  assert.equal(resolveCertificateMode(null, null, "auto"), "auto");
});

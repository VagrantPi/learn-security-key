// 執行：node --test tests/*.cjs
const test = require("node:test");
const assert = require("node:assert");
const crypto = require("node:crypto");
const { derToRaw, rpIdAllowed, phishing, parseAuthData } = require("../ch01/lab.js");

test("DER 簽章轉換後仍能驗證（含 r、s 開頭是 0 的情況）", () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  for (let i = 0; i < 1500; i++) {
    const data = Buffer.from("challenge " + i);
    const raw = derToRaw(new Uint8Array(crypto.sign("sha256", data, privateKey)));
    assert.ok(crypto.verify("sha256", data, { key: publicKey, dsaEncoding: "ieee-p1363" }, raw));
  }
});

test("不正確的 DER 會被拒絕", () => {
  for (const bad of [[], [0x30, 0x00], [0x30, 0x04, 0x02, 0x01, 0x01, 0x02]]) assert.throws(() => derToRaw(new Uint8Array(bad)));
});

test("RP ID 要和網域相同或是上層網域", () => {
  assert.ok(rpIdAllowed("github.com", "github.com"));
  assert.ok(rpIdAllowed("login.github.com", "github.com"));
  assert.ok(!rpIdAllowed("g1thub.com", "github.com"));
  assert.ok(!rpIdAllowed("evilgithub.com", "github.com"));
  assert.ok(!rpIdAllowed("github.com", "login.github.com"));
});

test("釣魚模擬：只有真網域會簽章", () => {
  assert.deepStrictEqual(phishing("login.github.com", "github.com", "github.com"), { browser: true, key: true });
  assert.deepStrictEqual(phishing("g1thub.com", "github.com", "github.com"), { browser: false, key: false });
  assert.deepStrictEqual(phishing("g1thub.com", "g1thub.com", "github.com"), { browser: true, key: false });
});

test("讀出 UP、UV 和計數器", () => {
  const b = new Uint8Array(37); b[32] = 0b101; b[36] = 7;
  const a = parseAuthData(b);
  assert.deepStrictEqual([a.up, a.uv, a.backupEligible, a.counter], [true, true, false, 7]);
  assert.throws(() => parseAuthData(new Uint8Array(36)));
});

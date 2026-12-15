// 第 1 章的互動。一般 script（不是 module），直接用 file:// 開啟也能執行。
"use strict";

/* ---------- 純計算，tests/lab.test.cjs 會檢查 ---------- */

// WebAuthn 給的 ECDSA 簽章是 DER 格式，WebCrypto 要的是 r、s 各 32 bytes 接在一起
function derToRaw(der) {
  if (der[0] !== 0x30 || der[1] !== der.length - 2) throw new Error("不是 DER 格式的 P-256 簽章");
  let pos = 2;
  const out = new Uint8Array(64);
  for (const end of [32, 64]) {
    if (der[pos] !== 0x02) throw new Error("不是 DER 格式的 P-256 簽章");
    const len = der[pos + 1];
    let n = der.subarray(pos + 2, pos + 2 + len);
    if (n.length !== len) throw new Error("簽章被截斷");
    pos += 2 + len;
    while (n.length > 32 && n[0] === 0) n = n.subarray(1);
    if (n.length > 32) throw new Error("數字太大");
    out.set(n, end - n.length);
  }
  if (pos !== der.length) throw new Error("簽章後面有多餘資料");
  return out;
}

// 教學簡化：真正的瀏覽器還會查公用字尾清單，擋掉 "com" 這種範圍太大的 RP ID
function rpIdAllowed(host, rpId) {
  return host === rpId || host.endsWith("." + rpId);
}

function phishing(host, rpId, registered) {
  const browser = rpIdAllowed(host, rpId);
  const key = browser && rpId === registered;
  return { browser, key };
}

function parseAuthData(bytes) {
  if (bytes.length < 37) throw new Error("authenticatorData 太短");
  const f = bytes[32];
  return {
    rpIdHash: bytes.slice(0, 32),
    up: !!(f & 1), uv: !!(f & 4), backupEligible: !!(f & 8),
    counter: new DataView(bytes.buffer, bytes.byteOffset + 33, 4).getUint32(0),
  };
}

function sameBytes(a, b) {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

if (typeof module !== "undefined") module.exports = { derToRaw, rpIdAllowed, phishing, parseAuthData, sameBytes };

/* ---------- 畫面 ---------- */

if (typeof document !== "undefined") {
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
  const short = (b) => { const h = hex(b); return h.length > 40 ? h.slice(0, 40) + "…（共 " + h.length / 2 + " bytes）" : h; };
  const random = (n) => crypto.getRandomValues(new Uint8Array(n));
  const sha256 = async (b) => new Uint8Array(await crypto.subtle.digest("SHA-256", b));
  const show = (el, kind, html) => { el.className = "msg " + kind; el.innerHTML = html; };

  /* 1. 流程：一步一步走 */
  // at：哪個角色在動作；from/to：誰傳給誰（0 網站、1 瀏覽器、2 security key）；add：[角色, 多拿到的東西]
  const FLOWS = {
    register: [
      { at: 0, from: 0, to: 1, wire: "challenge＋網站資訊", text: "你按下「註冊」。網站產生一段隨機的 challenge，交給瀏覽器。", add: [[0, "🎲 challenge"], [1, "🎲 challenge"]] },
      { at: 1, text: "瀏覽器先檢查：網站要求的 RP ID 和目前的網域相符嗎？相符後，把 challenge 和網址放進 clientDataJSON，算出雜湊。", add: [[1, "🧾 資料雜湊"]] },
      { at: 2, from: 1, to: 2, wire: "RP ID＋資料雜湊", text: "瀏覽器用 CTAP2 把 RP ID 和雜湊交給 security key。", add: [[2, "🧾 資料雜湊"]] },
      { at: 2, touch: true, text: "security key 停下來等你確認。沒有你的同意，它不會繼續。" },
      { at: 2, text: "security key 為這個網站產生一對全新的鑰匙。", add: [[2, "🔑 私鑰"], [2, "🔓 公鑰"]] },
      { at: 1, from: 2, to: 1, wire: "公鑰＋credential ID", text: "只有公鑰和 credential ID 送出去。看看右邊：私鑰還留在 security key。", add: [[1, "🔓 公鑰"]] },
      { at: 0, from: 1, to: 0, wire: "公鑰＋credential ID", text: "網站檢查資料後存下公鑰，註冊完成。網站從頭到尾沒有拿到私鑰。", add: [[0, "🔓 公鑰"]] },
    ],
    login: [
      { at: 0, from: 0, to: 1, wire: "新的 challenge", text: "你按下「登入」。網站產生一段新的 challenge，和註冊時那段不同。", add: [[0, "🎲 新 challenge"], [1, "🎲 新 challenge"]] },
      { at: 1, text: "瀏覽器一樣先檢查網域，再把 challenge 和網址放進 clientDataJSON，算出雜湊。", add: [[1, "🧾 資料雜湊"]] },
      { at: 2, from: 1, to: 2, wire: "RP ID＋資料雜湊", text: "security key 用 RP ID 找出屬於這個網站的私鑰。", add: [[2, "🧾 資料雜湊"]] },
      { at: 2, touch: true, text: "再次等你確認。" },
      { at: 2, text: "security key 用私鑰簽章，內容包含 RP ID 的雜湊、確認狀態和資料雜湊。", add: [[2, "✍️ 簽章"]] },
      { at: 1, from: 2, to: 1, wire: "簽章", text: "送出去的是簽章，不是私鑰。", add: [[1, "✍️ 簽章"]] },
      { at: 0, from: 1, to: 0, wire: "簽章", text: "網站檢查 challenge、網址、RP ID 和簽章。全部正確，登入成功。", add: [[0, "✍️ 簽章"], [0, "✅ 通過"]] },
    ],
  };
  const START = { register: [[], [], []], login: [["🔓 公鑰"], [], ["🔑 私鑰"]] };
  let mode = "register", step = 0;

  function renderFlow() {
    const steps = FLOWS[mode], cur = steps[step - 1];
    const have = START[mode].map((x) => [...x]);
    steps.slice(0, step).forEach((s) => (s.add || []).forEach(([who, what]) => have[who].push(what)));
    const fresh = (cur?.add || []).map(([w, t]) => w + t);
    ["網站", "瀏覽器", "Security Key"].forEach((name, i) => {
      const box = $("actor" + i);
      box.classList.toggle("on", cur?.at === i);
      box.innerHTML = `<b>${name}</b><ul>${have[i].map((t) => `<li class="${fresh.includes(i + t) ? "new" : ""}">${t}</li>`).join("")}</ul>`;
    });
    const wire = $("wire");
    const moves = cur && cur.wire;
    wire.className = moves ? "wire" : "wire empty";
    wire.style.gridColumn = moves ? `${Math.min(cur.from, cur.to) + 1} / ${Math.max(cur.from, cur.to) + 2}` : "";
    wire.textContent = moves ? (cur.to > cur.from ? cur.wire + " →" : "← " + cur.wire) : cur ? "這一步沒有傳送資料" : "還沒開始";
    $("flowText").innerHTML = cur ? `<strong>第 ${step}／${steps.length} 步</strong>　${cur.text}` : "按「下一步」開始。先猜猜看，網站最後會拿到什麼？";
    $("flowPrev").disabled = step === 0;
    const next = $("flowNext");
    next.disabled = step === steps.length;
    next.textContent = cur?.touch ? "👆 碰一下，同意" : step === steps.length ? "完成" : "下一步";
    for (const m of ["register", "login"]) $("mode-" + m).setAttribute("aria-pressed", String(m === mode));
  }
  for (const m of ["register", "login"]) $("mode-" + m).onclick = () => { mode = m; step = 0; renderFlow(); };
  $("flowNext").onclick = () => { step++; renderFlow(); };
  $("flowPrev").onclick = () => { step--; renderFlow(); };
  renderFlow();

  /* 2. 簽章實驗 */
  const ALG = { name: "ECDSA", namedCurve: "P-256" }, SIGN = { name: "ECDSA", hash: "SHA-256" };
  const s = { pair: null, challenge: null, sig: null, signer: "" };
  function renderSign() {
    $("vKey").textContent = s.pair ? "已產生，留在裝置裡（這個網頁也不能匯出它）" : "—";
    $("vPub").textContent = s.pub ? short(s.pub) : "—";
    $("vChal").textContent = s.challenge ? short(s.challenge) : "—";
    $("vSig").textContent = s.sig ? `${short(s.sig)}，簽的人：${s.signer}` : "—";
    $("bChal").disabled = !s.pair;
    $("bSign").disabled = $("bEvil").disabled = !s.challenge;
    $("bVerify").disabled = !s.sig;
  }
  const signOut = $("signOut");
  const act = (id, fn) => {
    $(id).onclick = async () => {
      try { await fn(); } catch (e) { show(signOut, "bad", `<strong>無法執行</strong>　${esc(e.message)}`); }
      renderSign();
    };
  };
  act("bKey", async () => {
    s.pair = await crypto.subtle.generateKey(ALG, false, ["sign", "verify"]);
    s.pub = await crypto.subtle.exportKey("raw", s.pair.publicKey);
    s.challenge = s.sig = null;
    show(signOut, "", "鑰匙產生好了，公鑰已交給網站。接著讓網站出題目。");
  });
  act("bChal", async () => {
    const old = !!s.sig;
    s.challenge = random(32);
    show(signOut, "", old ? "網站換了新題目，但簽章還是舊的。<strong>先猜結果，再按「網站驗證」。</strong>" : "網站送出 challenge 了。用私鑰簽章看看。");
  });
  act("bSign", async () => {
    s.sig = await crypto.subtle.sign(SIGN, s.pair.privateKey, s.challenge); s.signer = "你";
    show(signOut, "", "簽好了，讓網站用公鑰驗證。");
  });
  act("bEvil", async () => {
    const evil = await crypto.subtle.generateKey(ALG, false, ["sign"]);
    s.sig = await crypto.subtle.sign(SIGN, evil.privateKey, s.challenge); s.signer = "攻擊者";
    show(signOut, "", "攻擊者沒有你的私鑰，只好用自己的鑰匙簽。讓網站驗證看看。");
  });
  act("bVerify", async () => {
    const ok = await crypto.subtle.verify(SIGN, s.pair.publicKey, s.sig, s.challenge);
    if (ok) show(signOut, "ok", "<strong>✓ 驗證成功</strong>　這個簽章對應目前的 challenge 和你的公鑰。<br>✏️ 現在按「網站出新題目」，<b>不要重新簽章</b>，直接再驗證一次。");
    else if (s.signer === "攻擊者") show(signOut, "bad", "<strong>✗ 驗證失敗</strong>　這不是用你的私鑰簽的。攻擊者就算有公鑰，也做不出正確的簽章。");
    else show(signOut, "bad", "<strong>✗ 驗證失敗</strong>　簽章是舊題目的，不能用在新題目。這就是 challenge 防止重放攻擊的方法。");
  });
  if (!globalThis.crypto?.subtle) {
    $("bKey").disabled = true;
    show(signOut, "bad", "這個網址不能使用瀏覽器的密碼學功能。請改用 https 或 <code>http://localhost</code> 開啟。");
  }
  renderSign();

  /* 3. 釣魚模擬 */
  function renderPhish() {
    const host = $("pHost").value, rpId = $("pRp").value, r = phishing(host, rpId, "github.com");
    const li = (state, text) => `<li class="${state}">${{ ok: "✓", bad: "✗", skip: "—" }[state]} ${text}</li>`;
    $("pChecks").innerHTML =
      li(r.browser ? "ok" : "bad", `<b>瀏覽器</b>：目前在 <code>${host}</code>，網頁要求 <code>${rpId}</code>，${r.browser ? "網域相符，放行。" : "網域不符，直接拒絕。"}`) +
      li(!r.browser ? "skip" : r.key ? "ok" : "bad", `<b>Security key</b>：${!r.browser ? "沒有收到請求。" : r.key ? "找到 github.com 的鑰匙，請你確認後簽章。" : `沒有 <code>${rpId}</code> 的鑰匙，不會簽章。`}`);
    show($("pOut"), r.key ? "ok" : "bad", r.key
      ? "<strong>可以登入</strong>　這是真正的 GitHub 網域。"
      : `<strong>沒有產生簽章</strong>　${host === "g1thub.com" ? "就算你完全沒發現網址是假的，攻擊者也拿不到東西。" : "要求的網站和鑰匙不符。"}`);
  }
  $("pHost").onchange = $("pRp").onchange = renderPhish;
  renderPhish();

  /* 4. 真正的 WebAuthn。沒有伺服器，由這個網頁扮演網站 */
  const rp = { id: location.hostname, cred: null };
  const realOut = $("realOut"), realData = $("realData"), realChecks = $("realChecks");
  const yes = (b) => (b ? "是" : "否");
  const list = (el, rows) => { el.innerHTML = rows.map(([k, v]) => `<dt>${k}</dt><dd>${esc(v)}</dd>`).join(""); };
  const readClient = (r) => JSON.parse(new TextDecoder().decode(r.clientDataJSON));
  const b64url = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

  async function baseChecks(client, type, challenge, auth) {
    return [
      [client.type === type, `類型是 <code>${type}</code>`],
      [client.challenge === b64url(challenge), "challenge 和剛才送出的一樣"],
      [client.origin === location.origin, `網址是 <code>${esc(location.origin)}</code>`],
      [sameBytes(auth.rpIdHash, await sha256(new TextEncoder().encode(rp.id))), `RP ID 的雜湊符合 <code>${esc(rp.id)}</code>`],
      [auth.up, "有人在場（UP）"],
    ];
  }
  function renderChecks(checks) {
    realChecks.innerHTML = checks.map(([ok, t]) => `<li class="${ok ? "ok" : "bad"}">${ok ? "✓" : "✗"} ${t}</li>`).join("");
    return checks.every(([ok]) => ok);
  }
  async function run(btn, fn) {
    $("bReg").disabled = $("bLogin").disabled = true;
    realData.innerHTML = realChecks.innerHTML = "";
    show(realOut, "", "等待你在裝置上確認…");
    try { await fn(); } catch (e) {
      show(realOut, "bad", e.name === "NotAllowedError"
        ? "<strong>沒有完成</strong>　你取消了、等太久，或沒有可用的裝置。可以再按一次。"
        : `<strong>發生錯誤</strong>　${esc(e.name)}：${esc(e.message)}`);
    }
    $("bReg").disabled = false;
    $("bLogin").disabled = !rp.cred;
    btn.focus();
  }

  $("bReg").onclick = () => run($("bReg"), async () => {
    const challenge = random(32);
    const cred = await navigator.credentials.create({ publicKey: {
      challenge, timeout: 60000, attestation: "none",
      rp: { id: rp.id, name: "學習 Security Key" },
      user: { id: random(16), name: "learner", displayName: "學習用帳號" },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
      authenticatorSelection: { residentKey: "discouraged", userVerification: "preferred" },
    } });
    const res = cred.response, spki = res.getPublicKey(), alg = res.getPublicKeyAlgorithm();
    if (!spki) throw new Error("瀏覽器無法讀取這種公鑰");
    const auth = parseAuthData(new Uint8Array(res.getAuthenticatorData()));
    const ok = renderChecks(await baseChecks(readClient(res), "webauthn.create", challenge, auth));
    list(realData, [
      ["公鑰", short(spki)], ["credential ID", short(cred.rawId)],
      ["演算法", alg === -7 ? "ES256（P-256）" : "RS256（RSA）"],
      ["有驗證是本人（UV）", yes(auth.uv)], ["可同步到其他裝置", yes(auth.backupEligible)],
    ]);
    if (!ok) return show(realOut, "bad", "<strong>檢查沒有通過</strong>　真正的網站會拒絕這次註冊。");
    rp.cred = { id: cred.rawId, spki, alg };
    show(realOut, "ok", "<strong>✓ 註冊成功</strong>　下面就是網站拿到的資料，裡面沒有私鑰。接著按「用它登入」。");
  });

  $("bLogin").onclick = () => run($("bLogin"), async () => {
    const challenge = random(32), c = rp.cred;
    const cred = await navigator.credentials.get({ publicKey: {
      challenge, timeout: 60000, rpId: rp.id, userVerification: "preferred",
      allowCredentials: [{ type: "public-key", id: c.id }],
    } });
    const res = cred.response, authBytes = new Uint8Array(res.authenticatorData), auth = parseAuthData(authBytes);
    const signed = new Uint8Array([...authBytes, ...await sha256(res.clientDataJSON)]);
    const ec = c.alg === -7;
    const imp = ec ? ALG : { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
    const key = await crypto.subtle.importKey("spki", c.spki, imp, false, ["verify"]);
    const sig = new Uint8Array(res.signature);
    const good = await crypto.subtle.verify(ec ? SIGN : imp, key, ec ? derToRaw(sig) : sig, signed);
    const checks = await baseChecks(readClient(res), "webauthn.get", challenge, auth);
    const ok = renderChecks([...checks, [good, "簽章能用註冊時的公鑰驗證"]]);
    list(realData, [
      ["簽章", short(sig)], ["有驗證是本人（UV）", yes(auth.uv)],
      ["使用次數計數器", auth.counter || "0（許多可同步的 passkey 固定回報 0）"],
    ]);
    show(realOut, ok ? "ok" : "bad", ok
      ? "<strong>✓ 登入成功</strong>　下面是網站做的每一項檢查。再登入一次，簽章會不一樣。"
      : "<strong>檢查沒有通過</strong>　真正的網站會拒絕這次登入。");
  });

  if (!globalThis.PublicKeyCredential || !isSecureContext || !rp.id || /^[\d.]+$|:/.test(rp.id)) {
    $("bReg").disabled = true;
    show(realOut, "bad", "這個網址不能使用 WebAuthn。請在專案資料夾執行 <code>python3 -m http.server 8766</code>，再開啟 <code>http://localhost:8766/ch01/</code>。不能用 127.0.0.1，因為 RP ID 必須是網域名稱。");
  }

  /* 5. 測驗 */
  const QUIZ = [
    { q: "Chrome 和 YubiKey 之間使用哪個協定？", a: ["WebAuthn", "CTAP2", "HTTPS"], ok: 1, why: "瀏覽器對 security key 說 CTAP2，較舊的情況會用 CTAP1／U2F。WebAuthn 是網站和瀏覽器之間的協定。" },
    { q: "網站的公鑰資料庫外洩，攻擊者能直接登入嗎？", a: ["不能，公鑰只能檢查簽章", "能，公鑰等於密碼", "能，但要先解開雜湊"], ok: 0, why: "產生簽章需要私鑰，而網站從來沒有拿到私鑰。" },
    { q: "為什麼每次登入都要換 challenge？", a: ["讓簽章變短", "避免舊簽章被重複使用", "加密使用者名稱"], ok: 1, why: "舊簽章對應舊 challenge，用在新題目上會驗證失敗。第 8 節的簽章實驗可以試試看。" },
    { q: "只碰一下 security key，證明了什麼？", a: ["一定是本人", "有人在場", "網站是真的"], ok: 1, why: "碰一下是 UP（有人在場）。要確認是本人，需要 PIN 或指紋等 UV。" },
    { q: "下列哪一項是 FIDO2 防不了的？", a: ["假網站騙你簽章", "重複使用舊簽章", "登入後 session 被惡意軟體偷走"], ok: 2, why: "FIDO2 保護的是登入過程。登入後的 session 被偷，要靠其他防護。" },
  ];
  const KEY = "lsk_quiz_ch01";
  let solved = new Set();
  try { solved = new Set(JSON.parse(localStorage.getItem(KEY) || "[]")); } catch (e) {}
  const score = () => { $("quizScore").textContent = solved.size === QUIZ.length ? "全部答對，第 1 章完成 🎉" : `已答對 ${solved.size}／${QUIZ.length} 題`; };
  QUIZ.forEach((item, qi) => {
    const f = document.createElement("fieldset");
    f.className = "q";
    f.innerHTML = `<legend>${qi + 1}. ${item.q}</legend>${item.a.map((t) => `<button type="button" class="opt">${t}</button>`).join("")}<div aria-live="polite"></div>`;
    const opts = [...f.querySelectorAll("button")], out = f.querySelector("div");
    const pick = (i) => {
      const ok = i === item.ok;
      opts.forEach((b, j) => { b.classList.toggle("right", ok && j === i); b.classList.toggle("wrong", !ok && j === i); });
      show(out, ok ? "ok" : "bad", ok ? `<strong>✓ 答對了</strong>　${item.why}` : "<strong>✗ 不是這個</strong>　再想想看，可以重選。");
      if (!ok) return;
      solved.add(qi);
      try { localStorage.setItem(KEY, JSON.stringify([...solved])); } catch (e) {}
      score();
    };
    opts.forEach((b, i) => (b.onclick = () => pick(i)));
    $("quiz").append(f);
    if (solved.has(qi)) pick(item.ok);
  });
  $("quizReset").onclick = () => { try { localStorage.removeItem(KEY); } catch (e) {} location.reload(); };
  score();
}

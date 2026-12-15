# 第 1 章　FIDO2 是什麼？

不需要密碼學背景。這一章會學到：

- FIDO2 由哪兩個協定組成，各管哪一段
- 註冊和登入時，網站、瀏覽器、金鑰各做了什麼
- 為什麼它能防釣魚，以及它防不了什麼

---

## 1. 一句話版本

**FIDO2 是一套登入標準，由 WebAuthn 和 CTAP2 兩個協定組成。** 它讓裝置用「金鑰簽章」證明你的身分，不需要把祕密交給網站。

---

## 2. 兩個協定各管一段

```text
網站  ←── WebAuthn ──→  瀏覽器／作業系統  ←── CTAP2 ──→  Security Key
(GitHub)                (Chrome)                      (YubiKey、WearAuthn)
```

| 協定 | 誰和誰溝通 | 誰制定 |
|---|---|---|
| **WebAuthn** | 網站和瀏覽器 | W3C |
| **CTAP2** | 瀏覽器／作業系統和外接的驗證裝置 | FIDO Alliance |

瀏覽器是中間人：對網站說 WebAuthn，對 security key 說 CTAP2。

如果用的是電腦內建的 Touch ID 或 Windows Hello，驗證裝置就在電腦裡，通常不會用到 CTAP2。

> 💡 **補充**：CTAP2 的前身是 **U2F**，現在也稱為 CTAP1。許多 security key 兩種都支援。

---

## 3. 核心概念：一對鑰匙

每次註冊都會產生一對數學上相關的鑰匙：

| | 誰持有 | 用途 |
|---|---|---|
| **私鑰** | 你的驗證裝置 | 產生簽章 |
| **公鑰** | 網站 | 檢查簽章 |

可以把私鑰想成印章，公鑰想成印鑑卡。看著印鑑卡能核對印章，但不能拿它來蓋章。

和密碼比較：

| | 密碼 | FIDO2 |
|---|---|---|
| 網站存什麼 | 密碼的雜湊 | 公鑰 |
| 網站資料庫外洩 | 攻擊者可以離線猜密碼 | 公鑰不能用來登入 |
| 登入時送出什麼 | 密碼本身 | 一次性的簽章 |
| 不同網站 | 常有人重複使用 | 每次註冊都是新的鑰匙 |

---

## 4. 註冊：把公鑰交給網站

```text
網站                  瀏覽器                 Security Key
 │── challenge ────────→│                         │
 │                      │── 網站 ID、資料雜湊 ───→│
 │                      │                         │ 1. 請你確認
 │                      │                         │ 2. 產生一對鑰匙
 │                      │←── 公鑰、credential ID ─│
 │←── 公鑰、credential ID│                         │
 │ 儲存                  │                         │
```

- **challenge**：網站每次產生的一段隨機資料。
- **credential ID**：這組鑰匙的編號，下次登入時用來找出它。

---

## 5. 登入：證明你有私鑰

```text
網站                  瀏覽器                 Security Key
 │── 新的 challenge ───→│                         │
 │                      │── 網站 ID、資料雜湊 ───→│
 │                      │                         │ 1. 請你確認
 │                      │                         │ 2. 用私鑰簽章
 │                      │←──────── 簽章 ──────────│
 │←──────── 簽章 ───────│                         │
 │ 用公鑰檢查            │                         │
```

challenge 每次都不同，所以錄下昨天的簽章，今天也不能拿來登入。這叫做防止**重放攻擊**。

security key 收到的不是 challenge 原文。瀏覽器會把 challenge 和目前的網址放進一份資料（`clientDataJSON`），只把這份資料的雜湊交給 security key。

---

## 6. 為什麼能防釣魚？

假設你被騙到 `g1thub.com`，它想騙你登入 `github.com`：

1. 網頁要求 `github.com` 的簽章，**瀏覽器會拒絕**，因為網域不符。
2. 網頁改成要求 `g1thub.com` 的簽章，**security key 找不到對應的鑰匙**。
3. 就算中間有人轉送資料，簽章也包含網站 ID 和網址資訊，**真正的網站檢查時會發現不符**。

> 📌 **記住**：檢查網域的是程式，不是你的眼睛。

一次性簡訊驗證碼沒有這項保護，因為你可能會親手把它輸入假網站。

### FIDO2 防不了什麼

- 電腦中了惡意軟體，登入後的 session 被偷走
- 網站還留著較弱的登入方式，例如簡訊或客服重設
- 你在裝置上替不認識的請求按下同意
- 驗證裝置本身有漏洞

---

## 7. 必懂名詞

| 名詞 | 白話 |
|---|---|
| **RP**（Relying Party） | 你要登入的網站 |
| **RP ID** | 網站的識別名稱，通常是網域，例如 `github.com` |
| **Authenticator** | 保管私鑰並簽章的裝置或軟體 |
| **UP**（User Presence） | 確認「有人在場」，例如碰一下 |
| **UV**（User Verification） | 確認「是本人」，例如 PIN 或指紋 |

> 📌 **記住**：UP 不等於 UV。撿到你鑰匙的人也能碰一下，但不知道你的 PIN。

**Passkey** 是以 FIDO2 為基礎、可用來無密碼登入的憑證。有些存在單一裝置裡，有些會透過雲端加密同步。所以「私鑰永遠不離開裝置」只適用前者，但兩者都不會把私鑰交給網站。

---

## 8. 動手做

### 練習 A：觀察真正的流程

1. 打開 [webauthn.io](https://webauthn.io)。
2. 輸入任意名稱，按 **Register**，完成註冊。
3. 按 **Authenticate**，完成登入。

> ✏️ 觀察看看：兩次都要你確認，但過程中沒有設定任何密碼。

### 練習 B：自己扮演三個角色

在終端機逐段執行。這裡只模擬「簽章與驗證」，不是完整的 FIDO2。

```bash
# 使用暫存資料夾
cd "$(mktemp -d)"

# 註冊：security key 產生一對鑰匙，公鑰交給網站
openssl ecparam -name prime256v1 -genkey -noout -out private.pem
openssl ec -in private.pem -pubout -out public.pem

# 登入：網站送出隨機 challenge
openssl rand -hex 32 > challenge.txt

# security key 用私鑰簽章
openssl dgst -sha256 -sign private.pem -out signature.bin challenge.txt

# 網站用公鑰檢查，應該顯示 Verified OK
openssl dgst -sha256 -verify public.pem -signature signature.bin challenge.txt
```

接著模擬攻擊者重複使用舊簽章：

```bash
# 網站換了新的 challenge，舊簽章應該驗證失敗
# 依 openssl 版本，會顯示 Error Verifying Data 或 Verification failure
openssl rand -hex 32 > challenge.txt
openssl dgst -sha256 -verify public.pem -signature signature.bin challenge.txt
```

`prime256v1` 就是 P-256，也是 FIDO2 最常用的 ES256 演算法所用的曲線。

---

## 9. 補充教材：在 WearAuthn 找到這些概念

[WearAuthn](https://github.com/fmeum/WearAuthn) 是把手錶變成 security key 的開源 app，所以它實作的是圖中的 **CTAP2 右側**。

**第一次讀可以跳過這節。** 想看真實程式碼時，每次只找一列，不需要讀懂整個檔案。

| 本章概念 | WearAuthn 的位置 | 看什麼 |
|---|---|---|
| 註冊與登入的入口 | [Authenticator.kt:27](https://github.com/fmeum/WearAuthn/blob/e9a310061eddf6ce6b903357488eda26ae1a7e56/authenticator/src/main/java/me/henneke/wearauthn/fido/ctap2/Authenticator.kt#L27) | `MakeCredential` 是註冊，`GetAssertion` 是登入 |
| 請使用者確認 | [Authenticator.kt:207](https://github.com/fmeum/WearAuthn/blob/e9a310061eddf6ce6b903357488eda26ae1a7e56/authenticator/src/main/java/me/henneke/wearauthn/fido/ctap2/Authenticator.kt#L207) | 沒有同意就回傳錯誤 |
| 產生一對鑰匙 | [Keystore.kt:172](https://github.com/fmeum/WearAuthn/blob/e9a310061eddf6ce6b903357488eda26ae1a7e56/authenticator/src/main/java/me/henneke/wearauthn/fido/context/Keystore.kt#L172) | `secp256r1` 是 P-256 的另一個名稱 |
| 用私鑰簽章 | [Keystore.kt:489](https://github.com/fmeum/WearAuthn/blob/e9a310061eddf6ce6b903357488eda26ae1a7e56/authenticator/src/main/java/me/henneke/wearauthn/fido/context/Keystore.kt#L489) | `SHA256withECDSA` 對應 ES256 |
| 鑰匙綁定網站 | [Keystore.kt:589](https://github.com/fmeum/WearAuthn/blob/e9a310061eddf6ce6b903357488eda26ae1a7e56/authenticator/src/main/java/me/henneke/wearauthn/fido/context/Keystore.kt#L589) | 用 `rpIdHash` 檢查 credential ID 是否屬於這個網站 |

WearAuthn 是真實專案，**不代表每個做法都是範本**。例如它透過 NFC 使用時，會直接把「靠近」當成使用者同意。之後講到 UP 和 UV 時，會拿這點當案例討論。

---

## 10. 自我檢查

先自己回答，再展開答案。

<details>
<summary>1. Chrome 和 YubiKey 之間使用哪個協定？</summary>

CTAP2，較舊的情況會用 CTAP1／U2F。WebAuthn 是網站和瀏覽器之間的協定。
</details>

<details>
<summary>2. 網站的公鑰資料庫外洩，攻擊者能直接登入嗎？</summary>

不能。公鑰只能檢查簽章，不能產生簽章。
</details>

<details>
<summary>3. 為什麼每次登入都要換 challenge？</summary>

避免攻擊者重複使用以前錄下的簽章。練習 B 的第二段就是這個情況。
</details>

<details>
<summary>4. 只碰一下 security key，能證明是本人嗎？</summary>

不能，只能證明有人在場（UP）。要證明是本人，需要 PIN 或指紋等驗證（UV）。
</details>

---

## 延伸閱讀

- [WebAuthn 規格（W3C）](https://www.w3.org/TR/webauthn-3/)：目前只要看前面的使用情境
- [CTAP 規格入口（FIDO Alliance）](https://fidoalliance.org/specifications/download/)：第 4 章再看即可

---

學完了！下一章：公鑰、私鑰與簽章（尚未撰寫）。[回到章節目錄](../../README.md)

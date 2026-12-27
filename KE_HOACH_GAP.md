# Kế hoạch 26/12 đến 03/01

Đề tài 26: danh tính mật mã cho các dịch vụ cloud-native. Nhóm: Hà Nhật Khoa, Nguyễn Tấn Dũng. Đề xuất đã nộp: [25520854_25520368.pdf](25520854_25520368.pdf).

**Dũng bắt đầu từ đây:** đọc mục 1 đến 3, khoảng 5 phút. Sau đó qua [việc của Dũng](#6-việc-của-dũng) và làm D1. Cách cài và chạy nằm ở [README](README.md).

| Mục | Trả lời câu hỏi |
|---|---|
| [1. Bài toán](#1-bài-toán) | Mình đang chứng minh điều gì? |
| [2. Hệ thống chạy thế nào](#2-hệ-thống-chạy-thế-nào) | Order đọc kho thì đi qua những đâu? |
| [3. Đang ở đâu](#3-đang-ở-đâu) | Xong gì rồi, còn gì? |
| [4. Lịch](#4-lịch) | Mỗi ngày ai làm gì? |
| [5. Quy ước chung](#5-quy-ước-chung) | Tên, cổng, mã lỗi mà cả hai phải theo |
| [6. Việc của Dũng](#6-việc-của-dũng) | D1 đến D4, có prompt |
| [7. Việc của Khoa](#7-việc-của-khoa) | K1 đến K4, có prompt |
| [8. Bản nộp](#8-bản-nộp) | Cuối cùng phải nộp gì |

## 1. Bài toán

Một cửa hàng nhỏ chạy ba dịch vụ trên cùng một cụm Kubernetes (k3s):

| Dịch vụ | Vai trò |
|---|---|
| **Inventory** (kho) | Giữ số lượng hàng. Bản ghi `S01` có số lượng 7. Đây là thứ cần bảo vệ. |
| **Order** (đặt hàng) | Được đọc `S01`. |
| **Billing** (thanh toán) | Là dịch vụ thật, hợp lệ, nhưng **không** được đọc kho. Mình dùng nó đóng vai kẻ tấn công. |

Nhiều hệ thống tin bất kỳ ai đã ở trong mạng nội bộ. Ở đây cách đó không ổn, vì hai lý do:

- Pod khởi động lại liên tục và đổi địa chỉ IP, nên nhìn IP không biết ai đang gọi.
- Chỉ cần một pod bị chiếm, nó gọi được mọi dịch vụ khác như người nhà.

Vì vậy trước khi trả số 7, Inventory phải trả lời được ba câu:

1. **Ai đang gọi?** Chứng minh bằng chứng chỉ, không bằng IP.
2. **Người này có được làm việc này không?** Danh tính thật chưa phải là quyền.
3. **Gọi giùm ai?** Khi Order hỏi thay cho người dùng, phải xét cả quyền của người dùng đó.

Dữ liệu trong kho cũng được mã hóa, nên lấy trộm được file vẫn không đọc được.

### Trước và sau

Nhóm dựng một bản không bảo vệ trước (gọi là bản đối chứng, *baseline*), rồi chạy cùng những lần gọi đó trên cả hai bản để báo cáo có cái so sánh.

| Lần gọi | Bản đối chứng | Bản cuối |
|---|---|---|
| Order đọc `S01` cho **An** | 200, số lượng 7 | 200, số lượng 7 |
| Order đọc `S01` cho **Bình** (chỉ được xem `S02`) | 200, số lượng 7 | 403, OPA từ chối |
| Order đọc `S01` cho **Chi** (chỉ được tạo đơn) | 200, số lượng 7 | Dừng ở STS, không gọi tới Inventory |
| Billing đọc `S01` | 200, số lượng 7 | Bị từ chối |

Đây là kết quả mong đợi. Phần nào đã chạy thật thì xem mục 3.

### Các mối nguy cần thử

| Mã | Chuyện xấu có thể xảy ra | Cách chặn | Bài thử | Hiện tại |
|---|---|---|---|---|
| T1 | Tin một pod chỉ vì IP của nó | mTLS, mỗi dịch vụ một chứng chỉ | TS-01 | Đạt |
| T2 | Lộ khóa hoặc mật khẩu dùng lâu dài | Chứng chỉ sống 1 giờ, tự đổi | TS-02 | Chưa (K4) |
| T3 | Dịch vụ thật nhưng làm quá quyền | OPA, mặc định từ chối | TS-03 | Đạt |
| T4 | Dịch vụ khác dùng khóa của kho, hoặc ai đó sửa dữ liệu | Vault và AES-256-GCM | TS-04 | Đạt |
| T5 | Đã thu hồi mà vẫn vào được | Chứng chỉ sống ngắn, thêm luật OPA chặn ngay | TS-05 | Chưa (K4) |
| T6 | Trộm chứng chỉ hoặc token rồi dùng ở chỗ khác | mTLS bắt chứng minh có khóa riêng, token gắn với một chứng chỉ | TS-06 | Chưa (D3) |
| T7 | Order dùng nhiều quyền hơn người dùng có | Đổi token để thu hẹp quyền | TS-07 | Chưa (K3, D2, D3) |

T1 đến T6 có trong đề xuất đã nộp. T7 trong đó ghi là phần mở rộng.

## 2. Hệ thống chạy thế nào

```text
              SPIRE agent (cùng máy)
      ┌───────────────┴──────────────┐
      │ SVID qua socket              │ SVID qua socket
┌─ Pod Order ──────┐          ┌─ Pod Inventory ───────────────┐
│     ▼            │          │      ▼                        │
│   Envoy ─────────┼── mTLS ─►│    Envoy ─────► app ──► OPA   │
│     ▲            │          │      │ ▲        │ │           │
│     │ :9000      │          │      │ └─ :9002 ┘ ▼           │
│    app           │          │      │     kho SQLite (bản mã)│
└──────────────────┘          └──────┼────────────────────────┘
                                     │ mTLS, trình SVID của Inventory
                                     ▼
                                   Vault (giữ khóa chính)
```

| Món | Việc duy nhất của nó |
|---|---|
| **SPIRE** | Cấp cho mỗi dịch vụ một chứng chỉ ngắn hạn, gọi là **SVID**. Tên bên trong có dạng `spiffe://shop.test/order`. |
| **Envoy** | Đứng cạnh mỗi app. Giữ SVID, nói mTLS, và báo cho app biết ai gọi. App không có dòng code TLS nào. |
| **OPA** | Trả lời được hay không: người này có được làm việc này không? |
| **Vault** | Giữ khóa chính, không bao giờ đưa ra ngoài. Chỉ mở khóa dữ liệu cho Inventory. |

**Một lần đọc, từng bước**

1. App Order gọi Envoy của mình ở `127.0.0.1:9000`.
2. Hai Envoy kiểm chứng chỉ của nhau qua TLS 1.3.
3. Envoy của Inventory ghi tên bên gọi vào header `x-forwarded-client-cert` (gọi tắt là XFCC), và xóa mọi bản do bên ngoài tự gửi.
4. App Inventory hỏi OPA. OPA nói không, hoặc OPA bị tắt, thì dừng và trả 403.
5. App đọc bản ghi đã mã hóa, rồi nhờ Vault mở khóa dữ liệu, đi qua Envoy ở `127.0.0.1:9002`.
6. App giải mã và trả về 7.

OPA cho phép xong mới giải mã. Billing dừng ở bước 4 nên không đụng được tới khóa.

**Khi Order gọi thay người dùng** (ủy quyền, trong ghi chú gọi là F8, chưa làm)

1. Người dùng gửi token đăng nhập cho Order.
2. Order đưa token đó cho **STS**, một dịch vụ đổi token nhỏ, và nhận token mới. Token mới nói "An, thông qua Order, được đọc kho". Nó sống 5 phút và chỉ dùng được ở Inventory.
3. Order gọi Inventory kèm token mới. Inventory kiểm token, kiểm đúng là Order đang gửi, rồi hỏi OPA về cả người dùng.

## 3. Đang ở đâu

Tính đến 27/12. Mỗi cổng chỉ được coi là đạt khi có log chạy thật trên cụm, nằm trong `evidence/`.

| Cổng | Câu hỏi | Hiện tại |
|---|---|---|
| G0 | Inventory có biết ai đang gọi không? | **Đạt** |
| G1 | Người không có quyền có bị từ chối không? | **Đạt** |
| G2 | Kho có được mã hóa, khóa nằm trong Vault không? | **Đạt** |
| G3 | Cấp, đổi, thu hồi chứng chỉ mất bao lâu? | Chưa làm |
| G4 | Inventory có phân biệt được An, Bình, Chi không? | Chưa làm |
| G5 | Chạy nhanh chậm ra sao, báo cáo xong chưa? | Chưa làm |

Code đã nằm trên `main`: G0 và G1 ở [PR 1](https://github.com/khoahaaoj/nt219-service-identity/pull/1), G2 ở [PR 2](https://github.com/khoahaaoj/nt219-service-identity/pull/2).

Order và Billing vẫn là container tạm. D1 thay chúng bằng dịch vụ thật, sau đó phải chạy lại TS-01, TS-03 và TS-04.

## 4. Lịch

Mỗi tối: gộp vào `main` và chạy lại tất cả trên cụm.

| Ngày | Khoa | Dũng | Tối phải có |
|---|---|---|---|
| **T7 26/12** | K1 ✅ K2 ✅ | D1: Order, Billing, bản đối chứng | Order 200, Billing 403 |
| **CN 27/12** | Xem D1, bắt đầu K3 | D2: người dùng thử, STS, unit test | STS cấp được token trong unit test |
| **T2 28/12** | K3: kiểm token ở Inventory | D2: đưa STS lên cụm, Order đổi token | Order gọi Inventory bằng token đã đổi |
| **T3 29/12** | K3: gắn token với chứng chỉ | D3: làm phần đó ở phía STS | An 200, Bình 403, Chi dừng ở STS |
| **T4 30/12** | K4: TS-02 và TS-05 | D3: TS-06 và TS-07 | **Đạt G3, G4.** Khóa code |
| **T5 31/12** | Báo cáo: kiến trúc, luồng dữ liệu, bảng khóa, so P1 với P2 | D4: độ trễ, biểu đồ, bảng truy vết | Mục nào của báo cáo cũng có bản nháp |
| **T6 01/01** | Dự phòng | Dự phòng | |
| **T7 02/01** | Slide, dựng lại phần của Dũng theo README | Quay demo, dựng lại phần của Khoa theo README | Người này giải thích được phần của người kia |
| **CN 03/01** | Chốt báo cáo và slide | Chốt repo, số liệu, video | Sẵn sàng nộp |

03/01 là hạn nhóm tự đặt, không phải hạn chính thức. Nếu trễ thì giữ thứ tự này: G4 chưa gắn chứng chỉ, G4 có gắn, G3, rồi đo. Không nhảy cổng.

## 5. Quy ước chung

Muốn đổi gì ở mục này thì báo người kia trước.

### Tên và cổng

| Món | Giá trị |
|---|---|
| Trust domain, namespace | `shop.test`, `shop` (bản đối chứng: `shop-baseline`) |
| ServiceAccount | `order`, `inventory`, `billing`, `sts` |
| Danh tính | `spiffe://shop.test/<dịch vụ>` |
| App | chỉ nghe `127.0.0.1:8080` |
| Envoy nhận cuộc gọi | cổng `8443`, TLS 1.3, dùng `deploy/envoy/inbound.yaml` |
| Envoy gọi đi | `127.0.0.1:9000` tới Inventory, `9001` tới STS (thêm ở D2), `9002` tới Vault (chỉ Inventory có) |
| Image | `shop-<dịch vụ>:dev`, do `deploy/up.sh` build từ `services/<dịch vụ>/Dockerfile` |

### API

| Dịch vụ | Đường dẫn | Ghi chú |
|---|---|---|
| Inventory | `GET /inventory/{sku}` | Trả `{"sku":"S01","quantity":7}` |
| Order | `GET /stock/{sku}` | Token người dùng ở `Authorization: Bearer <token>` |
| Billing | `GET /try/{sku}` | Gọi Inventory bằng danh tính của chính nó |
| STS | `POST /token` | Gửi dạng form, theo RFC 8693 |

| Mã Inventory trả về | Nghĩa |
|---|---|
| 200 | Được phép |
| 401 | Không rõ ai gọi, hoặc token sai |
| 403 | Biết là ai nhưng không cho, hoặc OPA bị tắt |
| 404 | Không có mã hàng này |
| 500 | Bản ghi trong kho đã bị sửa |
| 503 | Không dùng được Vault |

### Các chế độ của Inventory (`AUTH_MODE`)

| Giá trị | Kiểm gì | Hiện tại |
|---|---|---|
| `baseline` | Không kiểm gì, chỉ để so sánh | Có rồi |
| `service` | Chứng chỉ và OPA | Có rồi |
| `bearer` | Thêm token của người dùng | K3 |
| `cnf` | Thêm: token phải đúng là của chứng chỉ đang gọi. **Bản cuối** | K3 |

Thiếu biến này thì app không chịu khởi động.

### Người dùng thử

| Người | Scope trong token | Được đọc |
|---|---|---|
| An | `order:create inventory:read` | `S01` |
| Bình | `order:create inventory:read` | chỉ `S02` |
| Chi | `order:create` | không được đọc gì |

### Log và OPA

- Lần gọi nào cũng mang `X-Request-ID`.
- Mỗi app in một dòng JSON cho mỗi yêu cầu, có `request_id, service, caller, subject, sku, status, decision_id`. Không bao giờ ghi token hay khóa.
- Dữ liệu gửi OPA: `{"caller", "action": "read", "resource": "S01", "subject", "scope"}`. Hai trường cuối chỉ có sau khi đã kiểm token.

### Cách làm việc

- Mỗi việc một nhánh và một pull request. Người kia xem rồi mới gộp.
- Docstring, comment, commit và pull request viết tiếng Anh. Kế hoạch và README viết tiếng Việt.
- Không commit khóa, token hay secret.
- Chỉ ghi "đã test", "đã đo" khi có log trong `evidence/`.
- Mỗi máy tự tạo khóa Vault riêng ở `~/.config/nt219/vault-init.json`. Không gửi, không commit file này.
- Vừa khởi động lại máy, hoặc cụm chạy quá 20 giờ, thì chạy `deploy/vault.sh` trước khi test. Quên thì Inventory trả 503.

## 6. Việc của Dũng

Mỗi việc có mục tiêu, danh sách "xong khi", và một prompt để dán vào Claude. Bấm **Prompt** để mở.

Trước tiên lấy code mới nhất rồi dựng hệ thống. Máy chưa cài gì thì xem [README](README.md).

```bash
git switch main && git pull
```

```bash
deploy/up.sh
```

### D1. Order, Billing và bản đối chứng

**Mục tiêu:** thay hai container tạm bằng dịch vụ thật, và dựng bản không bảo vệ để so sánh.

**Cần biết trước**

- Trong `deploy/shop/order.yaml` và `billing.yaml`, chỉ sửa container `app`: dùng image của Dũng và bỏ lệnh `sleep`. Giữ tên `app` và giữ Python trong image, vì các script trong `tests/` chạy bên trong nó.
- Image Inventory chỉ nghe `127.0.0.1`. Bản đối chứng không có Envoy, nên manifest của nó phải cho app nghe `0.0.0.0`.
- Để bản đối chứng ở thư mục riêng, ví dụ `deploy/baseline/`, vì `deploy/up.sh` áp dụng mọi thứ trong `deploy/shop/`.

**Xong khi**

- [ ] Ở bản đối chứng, Order và Billing đều đọc được `S01` = 7, có log trong `evidence/baseline/`.
- [ ] Ở bản có bảo vệ, Order nhận 200, Billing nhận 403.
- [ ] `tests/ts01.sh`, `tests/ts03.sh`, `tests/ts04.sh` đạt lại với dịch vụ thật.
- [ ] Unit test đạt.

<details>
<summary><b>Prompt</b></summary>

```text
Đọc README.md và KE_HOACH_GAP.md. Làm gấp: viết code luôn, xong giải thích ngắn bằng tiếng Việt. Docstring, comment, commit và PR viết tiếng Anh.
Nhánh: dung/order-billing. Viết services/order và services/billing bằng FastAPI và httpx theo mục 5, mỗi cái có Dockerfile, X-Request-ID và log JSON. INVENTORY_URL đọc từ biến môi trường, có timeout, và trả đúng mã lỗi của Inventory cho bên gọi.
Viết manifest bản đối chứng trong namespace shop-baseline: HTTP thường, không Envoy, Inventory chạy AUTH_MODE=baseline và nghe 0.0.0.0. Viết pytest dùng một Inventory giả.
Đưa image mới vào deploy/shop/order.yaml và billing.yaml. Giữ tên container là "app" và giữ Python trong image.
Chạy thật và lưu output vào evidence/baseline/: cả Order và Billing đều phải đọc được S01 = 7. Sau đó chạy lại tests/ts01.sh, ts03.sh và ts04.sh.
```

</details>

### D2. Người dùng thử và STS

**Mục tiêu:** trước khi gọi Inventory, Order đổi token của người dùng lấy một token hẹp quyền hơn.

**Cần biết trước**

- SPIRE đã có sẵn entry cho `sts`.
- Cho STS một Envoy dùng `deploy/envoy/inbound.yaml`, và thêm cổng `127.0.0.1:9001` vào `deploy/envoy/outbound.yaml`.
- `deploy/up.sh` có danh sách dịch vụ để khởi động lại và chờ. Thêm `sts` vào đó.

**Xong khi**

- [ ] An và Bình đổi được token. Chi nhận `invalid_scope`.
- [ ] Bên gọi không phải Order thì nhận `invalid_client`.
- [ ] Đổi token thất bại thì Order dừng, không gọi Inventory.
- [ ] Trường hợp từ chối nào cũng có unit test.

<details>
<summary><b>Prompt</b></summary>

```text
Đọc KE_HOACH_GAP.md. Nhánh: dung/sts. Viết code luôn bằng FastAPI, PyJWT và cryptography, không tự viết thuật toán mật mã. Giải thích bằng tiếng Việt; docstring, comment, commit và PR viết tiếng Anh.
Mock IdP: script cấp token ES256 cho an, binh, chi. iss=https://idp.shop.test, sub=user:<tên>, aud=spiffe://shop.test/order, hạn 10 phút. An và Bình có scope "order:create inventory:read", Chi chỉ có "order:create".
STS: POST /token dạng form, nằm sau Envoy mTLS, lấy ID bên gọi từ XFCC. Kiểm theo thứ tự:
(1) bên gọi là spiffe://shop.test/order, sai thì invalid_client;
(2) grant_type là urn:ietf:params:oauth:grant-type:token-exchange và subject_token_type là urn:ietf:params:oauth:token-type:access_token, sai thì invalid_request;
(3) subject_token chỉ nhận ES256, đúng iss và aud, còn hạn, chưa có act, sai thì invalid_request;
(4) audience là spiffe://shop.test/inventory, sai thì invalid_target;
(5) scope cấp = scope xin ∩ scope người dùng ∩ scope Order được phép, hỏi OPA. Rỗng thì invalid_scope. OPA lỗi thì từ chối.
Token cấp ra: header typ=at+jwt, alg=ES256, kid. Claims iss=https://sts.shop.test, sub=user:an, aud=spiffe://shop.test/inventory, client_id và act.sub=spiffe://shop.test/order, scope, iat, exp 5 phút, jti. Phản hồi có access_token, issued_token_type, token_type=Bearer, expires_in, và header Cache-Control: no-store.
Khóa ký của IdP và của STS là hai khóa khác nhau, sinh lúc triển khai, nạp bằng Kubernetes Secret, không commit. JWKS công khai của STS đưa cho Inventory qua ConfigMap. Không ghi token vào log.
Sửa Order: có token người dùng thì đổi token trước rồi mới gọi Inventory. Đổi thất bại thì dừng, không gọi Inventory. Viết pytest cho mọi trường hợp từ chối.
Tham khảo: RFC 8693 mục 2 và 4.1, RFC 9068 mục 2, RFC 8725 mục 3.
```

</details>

### D3. Gắn token với chứng chỉ, TS-06 và TS-07

**Mục tiêu:** ai trộm được token mà không có chứng chỉ của Order thì cũng không dùng được.

**Cần biết trước**

- Các pod Order trên cùng một máy dùng chung một chứng chỉ (thấy ở TS-01). Muốn có chứng chỉ khác mà cùng danh tính để thử TS-06, tạo entry SPIRE thứ hai: cùng SPIFFE ID, khác selector.
- Chứng chỉ của Order tự đổi mới. Đổi xong thì token cũ không còn khớp, nên Order phải đổi token lại.

**Xong khi**

- [ ] TS-07: An 200, Bình 403, Chi dừng ở STS. Ở chế độ `service` thì cả ba đều đọc được, đó là phần so sánh.
- [ ] TS-06: token bị trộm nhận 401 ở chế độ `cnf`. Ở chế độ `bearer`, pod có danh tính Order nhưng chứng chỉ khác thì dùng được.
- [ ] Log nằm ở `evidence/ts06/` và `evidence/ts07/`, bên trong không có token.

<details>
<summary><b>Prompt</b></summary>

```text
Đọc KE_HOACH_GAP.md, services/sts và services/order. Nhánh: dung/cnf-ts07. Giải thích bằng tiếng Việt; docstring, comment, commit và PR viết tiếng Anh.
Thêm cnf.x5t#S256 vào token của STS (RFC 8705 mục 3.1): lấy Hash SHA-256 dạng hex của chứng chỉ Order trong XFCC, đổi sang base64url không có dấu =. Order nhận 401 invalid_token thì đổi token lại đúng một lần rồi gọi lại. Lần hai vẫn lỗi thì trả lỗi.
Viết tests/ts07.sh và chạy với AUTH_MODE=service, bearer, cnf: An 200, Bình 403 do OPA, Chi dừng ở STS. Ở chế độ service cả ba đều đọc được, đây là đối chứng.
Viết tests/ts06.sh: (a) chứng chỉ không kèm khóa riêng, và chứng chỉ từ trust domain lạ; (b) Billing dùng token của Order thì 401; pod có SPIFFE ID của Order nhưng chứng chỉ khác dùng lại token thì 401; cùng ca đó ở chế độ bearer thì lọt.
Lưu kết quả vào evidence/ts06 và evidence/ts07. Chỉ ghi claim đã che, không ghi token.
```

</details>

### D4. Đo tốc độ và bảng truy vết

**Mục tiêu:** cho thấy bảo mật làm chậm đi bao nhiêu, và nối từng mối nguy với bằng chứng của nó.

**Xong khi**

- [ ] Có CSV và biểu đồ p50, p95, tỷ lệ lỗi cho cả bốn chế độ.
- [ ] `report/truy_vet.md` nối T1 đến T7 với yêu cầu, cơ chế, bài thử và log. Dòng nào chưa có log thì ghi "chưa kiểm chứng".

<details>
<summary><b>Prompt</b></summary>

```text
Đọc KE_HOACH_GAP.md và evidence/. Nhánh: dung/measure. Giải thích bằng tiếng Việt; docstring, comment, commit và PR viết tiếng Anh.
Dùng k6 đo Order đọc S01 ở bốn bản: baseline, service, bearer, cnf. Cùng máy, cùng mức đồng thời, 3 lượt x 100 yêu cầu sau khi chạy nóng. Đo riêng bước đổi token. Xuất CSV, tính p50, p95 và tỷ lệ lỗi, vẽ biểu đồ, ghi cấu hình máy và phiên bản phần mềm.
Viết report/truy_vet.md: T1 đến T7, SR, CR, cơ chế, TS, kết quả, đường dẫn tới evidence. Dòng nào chưa có log thì ghi "chưa kiểm chứng", gồm cả phép phát lại JWT-SVID của TS-06.
```

</details>

## 7. Việc của Khoa

### K1 và K2. Xong ngày 26/12

| Bài thử | Cho thấy điều gì | Kết quả |
|---|---|---|
| TS-01 | Đổi pod, đổi IP vẫn nhận ra Order. Pod không có SVID thì không kết nối được. | 16 đạt, 0 hỏng |
| TS-03 | Billing nhận 403, kể cả khi giả header. Tắt OPA thì Order cũng bị từ chối. | 18 đạt, 0 hỏng |
| TS-04 | Sửa một bit, tráo hai bản ghi, hay Billing xin Vault mở khóa đều thất bại. | 25 đạt, 0 hỏng |

Log nằm ở `evidence/ts01/`, `evidence/ts03/` và `evidence/ts04/`.

### K3. Kiểm token ở Inventory

**Mục tiêu:** Inventory chỉ nhận token khi qua hết mọi bước kiểm, và không bao giờ quay về dùng quyền riêng của Order.

**Xong khi**

- [ ] Các trường hợp sau đều nhận 401: sai loại token, `alg` none, HS256, sai chữ ký, sai nơi cấp, sai nơi nhận, hết hạn, thiếu scope, token của bên gọi khác, thiếu hoặc sai `cnf`.
- [ ] OPA xét thêm người dùng và scope.

<details>
<summary><b>Prompt</b></summary>

```text
Đọc KE_HOACH_GAP.md, mục 8 của PHAN_BIEN_VA_KE_HOACH_DE_TAI_26.md (chỉ có trên máy Khoa) và services/inventory. Nhánh: khoa/g4-verify. Viết code luôn. Giải thích bằng tiếng Việt; docstring, comment, commit và PR viết tiếng Anh.
Viết verify_delegated_token bằng PyJWT theo đúng thứ tự ở mục 8. AUTH_MODE=bearer bỏ bước cnf. AUTH_MODE=cnf bắt buộc cnf.x5t#S256 khớp Hash trong XFCC. Sai bước nào cũng trả 401 invalid_token, không hỏi OPA, không quay về quyền riêng của Order. Mở rộng luật OPA để xét subject và scope.
pytest đủ ca: sai typ, alg none, HS256 ký bằng khóa công khai, sai chữ ký, sai iss, sai aud, hết hạn, thiếu scope, act.sub khác kênh, thiếu cnf, sai cnf. Khóa test sinh lúc chạy, không commit.
```

</details>

### K4. Vòng đời chứng chỉ, TS-02 và TS-05

**Mục tiêu:** đo xem một dịch vụ được cấp chứng chỉ, đổi chứng chỉ và mất quyền sau khi bị thu hồi mất bao lâu.

**Xong khi**

- [ ] Không tìm thấy secret cố định nào trong repo, image, manifest.
- [ ] Chứng chỉ hết hạn thì bị từ chối.
- [ ] Có CSV trong `evidence/ts02/` và `evidence/ts05/`, mỗi phép đo ít nhất 5 lần.

<details>
<summary><b>Prompt</b></summary>

```text
Đọc KE_HOACH_GAP.md và deploy/. Nhánh: khoa/g3-lifecycle. Viết script luôn. Giải thích bằng tiếng Việt; docstring, comment, commit và PR viết tiếng Anh.
TS-02: quét repo, image, manifest tìm secret cố định. Để một SVID hết hạn rồi gọi lại. Đo thời gian cấp SVID lần đầu khi tạo pod và thời gian đổi với TTL ngắn, ghi serial trước và sau.
TS-05: xóa registration entry của Billing và của Order. Đo từ lúc xóa tới lần bị từ chối đầu tiên theo hai cách: chờ SVID hết hạn, và chặn ngay bằng luật OPA. Tính cả kết nối đang mở.
Mỗi phép đo ít nhất 5 lần. Xuất CSV có mốc thời gian vào evidence/ts02 và evidence/ts05. Cuối script phải tạo lại entry đã xóa.
```

</details>

## 8. Bản nộp

Theo mục 10 của đề xuất đã nộp:

| Thứ phải nộp | Ai lo |
|---|---|
| Báo cáo, có phần so P1 với P2 | Cả hai |
| Repo có Dockerfile, manifest k3s, hướng dẫn dựng lại | Cả hai |
| Bộ thử đúng và thử tấn công, kèm log | Cả hai |
| CSV đo tốc độ và bảng truy vết | Dũng (D4) |
| Hướng dẫn vận hành ngắn: thêm dịch vụ, đổi chứng chỉ, xử lý khi một dịch vụ bị chiếm | **Chưa ai nhận** |

### Khác gì so với đề xuất

File PDF đã nộp thì giữ nguyên, không sửa. Khi viết báo cáo **đừng chép nguyên văn** các chỗ dưới đây. Đây là lựa chọn và phát hiện của nhóm, báo cáo phải nói rõ.

**PDF viết sai, báo cáo phải viết lại**

| Trong PDF | Vấn đề | Báo cáo viết |
|---|---|---|
| Mục 7, CR-04 | Còn sót câu nháp "hoặc nếu gửi thẳng dữ liệu lên Vault mã hóa thì ghi là..." | Bỏ câu đó. Nhóm dùng `transit/datakey`, app tự mã hóa bằng AES-256-GCM. |
| Mục 6, CR-02: khóa riêng "sinh tại workload" | SPIRE Agent mới là nơi tạo khóa, rồi đưa cho workload qua socket ([tài liệu SPIRE](https://spiffe.io/docs/latest/spire-about/spire-concepts/)) | "Khóa riêng sinh trên node bởi SPIRE Agent." |
| Mục 9, TS-06: phát lại JWT-SVID ở pod "không sở hữu private key tương ứng" | JWT-SVID là loại ai cầm cũng dùng được, không có bước chứng minh khóa riêng. Inventory cũng không nhận JWT-SVID. | Giữ dòng này trong bảng, ghi "chưa kiểm chứng". Thử phát lại bằng token đã đổi có `cnf`. |
| Mục 4, SR-02: không có secret dài hạn | Hệ thống vẫn có vài khóa sống lâu, xem danh sách dưới | Chỉ khẳng định cho chứng chỉ của các dịch vụ, và liệt kê ngoại lệ. |

Các khóa sống lâu phải khai trong báo cáo:

- Chứng chỉ TLS của Vault và khóa riêng của nó: sống 365 ngày, nằm trong Kubernetes Secret `vault-tls`.
- Unseal key và root token của Vault: nằm trong file trên máy người dựng.
- Khóa ký của IdP và STS: sẽ có khi làm D2, nằm trong Kubernetes Secret.

**PDF có nhắc nhưng nhóm không làm**

- Mật khẩu database động (AS3): ghi ngoài phạm vi.
- Log chống sửa và chống chối bỏ (AS6): log hiện tại không có chữ ký, và audit log của Vault mất khi pod bị xóa. Không tuyên bố hai tính chất này.

**Nhóm làm khác hoặc làm thêm**

- Làm sáu track: A, B, C, E, F, H. Trong PDF, F (ủy quyền) là phần mở rộng. Lý do: mục 16 của đề, cột Cử nhân, yêu cầu một luồng ủy quyền.
- Thêm Envoy cạnh mỗi app, PDF không nhắc tới. Báo cáo phải nói về rủi ro app tin header do Envoy ghi, và hai cách chặn: Envoy xóa header từ bên ngoài, app chỉ nghe `127.0.0.1`.

### Các mã dùng trong file này

| Mã | Nghĩa |
|---|---|
| K1 đến K4, D1 đến D4 | Việc của Khoa và của Dũng. Trong file PDF thì K1 đến K3 lại là kẻ tấn công. |
| G0 đến G5 | Các cổng nhóm tự đặt, qua lần lượt. Không phải "Track G" của đề. |
| TS-01 đến TS-07 | Các bài thử. TS-01 đến TS-06 lấy từ đề xuất. |
| T1 đến T7 | Các mối nguy |

Tài liệu: [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693.html) đổi token, [RFC 8705](https://www.rfc-editor.org/rfc/rfc8705.html) gắn token với chứng chỉ, [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html) dạng access token, [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html) dùng JWT cho an toàn.

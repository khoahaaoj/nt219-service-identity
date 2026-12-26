# Kế hoạch gấp 26/12 → 03/01

Mỗi ngày: sáng nhận việc, tối gộp vào `main` và chạy lại trên cụm. Một cổng chỉ tính là xong khi có log trong `evidence/`.

| Ngày | Khoa | Dũng | Tối phải có |
|---|---|---|---|
| **T7 26/12** | K1: đưa Inventory, Envoy, SPIRE, OPA vào repo | D1: Order, Billing, bản đối chứng | Order 200, Billing 403 trên cụm |
| **CN 27/12** | K1: TS-01, OPA chết thì từ chối. K2: dựng Vault, thử đăng nhập bằng SVID | D2: Mock IdP, STS bản bearer, pytest | **G0, G1 xong.** Inventory lấy được token Vault |
| **T2 28/12** | K2: mã hóa S01, TS-04 | D2: đưa STS lên cụm, Order đổi token | **G2 xong.** S01 trong kho là bản mã, đọc ra 7 |
| **T3 29/12** | K3: kiểm token tại Inventory, bearer rồi `cnf` | D3: gắn `cnf` ở STS, đổi lại token khi SVID xoay | An 200, Bình 403, Chi bị STS chặn |
| **T4 30/12** | K4: đo cấp, xoay, thu hồi (TS-02, TS-05) | D3: TS-06a, TS-06b, bảng ca TS-07 | **G3, G4 xong.** Khóa code tối nay |
| **T5 31/12** | Kiến trúc, F0–F14, bảng khóa, P1 so với P2 | D4: k6 p50/p95, biểu đồ, bảng truy vết T1–T7 | Bản nháp báo cáo đủ mục |
| **T6 01/01** | Dự phòng, sửa lỗi | Dự phòng, sửa lỗi | |
| **T7 02/01** | Slide, dựng lại phần của Dũng từ README | Quay demo, dựng lại phần của Khoa từ README | Hai người giải thích được phần của nhau |
| **CN 03/01** | Chốt báo cáo và slide | Chốt repo, số liệu, video | Bản nộp |

Trễ thì giữ đúng thứ tự G1 → G2 → G4 bearer → G4 `cnf` → G3 → đo. Không nhảy cổng.

## Quy ước chung (đổi thì báo người kia trước)

- Trust domain `shop.test`, namespace `shop`. ServiceAccount trùng tên dịch vụ: `order`, `inventory`, `billing`, `sts`. SPIFFE ID: `spiffe://shop.test/<tên>`.
- Mỗi pod có Envoy v1.40.2 lấy SVID từ SPIRE qua SDS. Bên nhận nghe mTLS TLS 1.3 ở cổng 8443, app chỉ nghe `127.0.0.1:8080`. Bên gọi gọi `http://127.0.0.1:9000` (Inventory) hoặc `:9001` (STS).
- Envoy bên nhận bắt buộc `forward_client_cert_details: SANITIZE_SET`. App lấy ID và hash chứng chỉ từ header XFCC.
- Inventory: `GET /inventory/{sku}` → `200 {"sku":"S01","quantity":7}`. Không rõ danh tính hoặc token sai: 401. OPA từ chối hoặc OPA lỗi: 403.
- Order: `GET /stock/{sku}`, header `Authorization: Bearer <token người dùng>`. Billing: `GET /try/{sku}`.
- Mọi cuộc gọi mang `X-Request-ID`. Mỗi app ghi log JSON một dòng: `request_id, service, caller, subject, sku, status, decision_id`. Không ghi token hay khóa.
- Input OPA: `{"caller","action":"read","resource":"S01","subject","scope"}`. Hai trường cuối chỉ có khi đã kiểm token.
- Biến `AUTH_MODE` của Inventory: `baseline` (tin mạng nội bộ, namespace riêng `shop-baseline`), `service` (chỉ xét dịch vụ, dùng cho TS-03), `bearer`, `cnf` (bản cuối). Thiếu biến thì app không khởi động.
- Người dùng: An đọc được S01; Bình chỉ S02; Chi chỉ có `order:create`.
- Thư mục: `services/<tên>/`, `policies/`, `deploy/`, `tests/`, `evidence/<mã TS>/`, `report/`.
- Mỗi việc một nhánh và một PR, người kia xem rồi gộp.
- `deploy/up.sh` tự build mọi `services/<tên>/Dockerfile` thành image `shop-<tên>:dev`. Dũng thay image của container `app` trong `deploy/shop/order.yaml` và `billing.yaml`, giữ tên `app` và giữ Python trong image vì `tests/` gọi vào đó.
- Dịch vụ nhận cuộc gọi (kể cả STS) dùng lại `deploy/envoy/inbound.yaml`. Thêm STS thì thêm một listener `127.0.0.1:9001` vào `deploy/envoy/outbound.yaml`.
- `deploy/entry.py` thêm tên DNS trùng tên dịch vụ vào mỗi entry, nên SVID có CN. Vault cần CN; mọi chỗ khác vẫn xét theo SPIFFE ID, không xét CN.
- Khởi động lại máy hoặc để cụm chạy quá 20 giờ thì chạy `deploy/vault.sh` trước khi test hay đo. Không chạy thì Inventory trả 503.
- Các pod cùng dịch vụ trên một node dùng chung một SVID (thấy trên cụm thử 26/12, `tests/ts01.sh` in lại số serial). Muốn có chứng chỉ khác cho TS-06b thì tạo entry thứ hai, cùng SPIFFE ID nhưng khác selector.

## Prompt cho Khoa

**K1. Inventory, Envoy, SPIRE, OPA (G0, G1)**

```text
Đọc KE_HOACH_GAP.md, lab-de26/NHAT_KY.md, lab-de26/m3/spire, m4/a, m5. Đây là đồ án thật, làm gấp: bạn viết code luôn, không dạy từng bước.
Tạo nhánh khoa/g0-g1. Chuyển code lab đã chạy vào services/inventory, policies, deploy theo quy ước chung; dùng Deployment, không dùng Pod rời. Thêm AUTH_MODE baseline và service, X-Request-ID, log JSON có decision_id. Viết deploy/up.sh dựng SPIRE, tạo entry cho order, inventory, billing, sts và triển khai lại được nhiều lần.
Test: pytest, opa test, và script tests/ts01.sh (scale Order lên 3, xóa pod, ghi pod/IP/serial; pod không SVID bị chặn), tests/ts03.sh (Billing 403, giả header XFCC vẫn là Billing, tắt OPA thì Order cũng bị từ chối).
Ghi rõ hai bản Order cùng node có chung serial SVID không, vì TS-06b cần. Lệnh cần sudo hoặc kubectl thì đưa tôi chạy. Lưu output thật vào evidence/.
```

**K2. Vault và AES-256-GCM (G2)**

```text
Đọc KE_HOACH_GAP.md và services/inventory. Nhánh khoa/g2-vault. Viết code luôn.
1) Dựng Vault bản Community trong cụm, có TLS, bật audit log và Transit, khóa inventory-kek. Không dùng dev mode; unseal key và root token không vào repo.
2) App không giữ SVID, nên thử trước: Envoy của Inventory mở mTLS tới Vault bằng SVID, Vault Cert Auth với allowed_uri_sans=spiffe://shop.test/inventory. Không chạy được thì chuyển sang JWT Auth và nói rõ vì sao. Kiểm tra chuyện gì xảy ra khi CA của SPIRE xoay (mặc định 24h).
3) Mỗi bản ghi một DEK từ transit/datakey, AES-256-GCM bằng thư viện cryptography, nonce 12 byte ngẫu nhiên, AAD gồm mã hàng và dịch vụ sở hữu. SQLite chỉ lưu bản mã, nonce, DEK đã bọc, phiên bản khóa. Chỉ giải mã sau khi OPA cho phép. Vault lỗi thì trả 503, không trả số lượng.
4) tests/ts04.sh: sửa 1 bit, tráo bản ghi S01/S02, Billing xin unwrap. Cả ba phải thất bại. Lưu output và audit log đã lọc vào evidence/ts04/.
```

**K3. Kiểm token tại Inventory (G4)**

```text
Đọc KE_HOACH_GAP.md, mục 8 của PHAN_BIEN_VA_KE_HOACH_DE_TAI_26.md và services/inventory. Nhánh khoa/g4-verify. Viết code luôn.
Viết verify_delegated_token bằng PyJWT theo đúng thứ tự "Inventory kiểm tra gì" ở mục 8. AUTH_MODE=bearer bỏ bước cnf, AUTH_MODE=cnf bắt buộc cnf.x5t#S256 khớp Hash trong XFCC. Sai bước nào cũng 401 invalid_token, không hỏi OPA, không quay về quyền riêng của Order. Mở rộng luật OPA xét thêm subject và scope.
pytest đủ ca: typ sai, alg none, HS256 ký bằng khóa công khai, sai chữ ký, sai iss, sai aud, hết hạn, thiếu scope, act.sub khác kênh, thiếu cnf, sai cnf. Khóa test sinh lúc chạy, không commit.
```

**K4. Vòng đời credential (G3)**

```text
Đọc KE_HOACH_GAP.md và deploy/. Nhánh khoa/g3-lifecycle. Viết script luôn.
TS-02: quét repo, image, manifest tìm secret tĩnh; đo thời gian cấp SVID lần đầu khi tạo pod và lúc xoay với TTL ngắn, ghi serial trước/sau.
TS-05: xóa registration entry của Billing và của Order, đo từ lúc xóa tới lần bị từ chối đầu tiên theo hai đường: chờ SVID hết hạn, và chặn ngay bằng luật OPA. Ghi cả kết nối đang mở.
Mỗi phép đo ít nhất 5 lần, xuất CSV có mốc thời gian vào evidence/ts02 và evidence/ts05. Cuối script phải tạo lại entry đã xóa.
```

## Prompt cho Dũng

**D1. Order, Billing, bản đối chứng**

```text
Đọc README.md và KE_HOACH_GAP.md. Làm gấp, viết code luôn, giải thích ngắn sau khi xong.
Nhánh dung/order-billing. Viết services/order và services/billing bằng FastAPI + httpx theo quy ước chung, có Dockerfile, X-Request-ID và log JSON. INVENTORY_URL đọc từ biến môi trường; có timeout; lỗi từ Inventory trả đúng mã cho bên gọi.
Viết manifest bản đối chứng trong namespace shop-baseline: HTTP thường, không Envoy, Inventory chạy AUTH_MODE=baseline. Trong lúc chờ Inventory thật thì dùng một bản giả trong tests/. Có pytest.
Chạy thật và lưu vào evidence/baseline/: cả Order và Billing đều đọc được S01 = 7.
```

**D2. Mock IdP và STS theo RFC 8693 (bản bearer)**

```text
Đọc KE_HOACH_GAP.md. Nhánh dung/sts. Viết code luôn, dùng FastAPI + PyJWT + cryptography, không tự viết thuật toán mật mã.
Mock IdP: script cấp token ES256 cho an, binh, chi; iss=https://idp.shop.test, sub=user:<tên>, aud=spiffe://shop.test/order, hạn 10 phút. An và Bình có scope "order:create inventory:read", Chi chỉ có "order:create".
STS: POST /token dạng form, nằm sau Envoy mTLS, lấy ID bên gọi từ XFCC. Kiểm theo thứ tự: (1) bên gọi là spiffe://shop.test/order, sai thì invalid_client; (2) grant_type là urn:ietf:params:oauth:grant-type:token-exchange và subject_token_type là urn:ietf:params:oauth:token-type:access_token, sai thì invalid_request; (3) subject_token chỉ nhận ES256, đúng iss, aud, còn hạn, chưa có act, sai thì invalid_request; (4) audience là spiffe://shop.test/inventory, sai thì invalid_target; (5) scope cấp = scope xin ∩ scope người dùng ∩ scope Order được phép, hỏi OPA, rỗng thì invalid_scope, OPA lỗi thì từ chối.
Token cấp: header typ=at+jwt, alg=ES256, kid; claims iss=https://sts.shop.test, sub=user:an, aud=spiffe://shop.test/inventory, client_id và act.sub=spiffe://shop.test/order, scope, iat, exp 5 phút, jti. Phản hồi có access_token, issued_token_type, token_type=Bearer, expires_in, header Cache-Control: no-store.
Khóa ký của IdP và STS là hai khóa khác nhau, sinh lúc triển khai, nạp bằng Kubernetes Secret, không commit. JWKS công khai của STS đưa cho Inventory qua ConfigMap. Log không chứa token.
Sửa Order: có token người dùng thì đổi token rồi mới gọi Inventory; đổi thất bại thì dừng, không gọi Inventory. pytest cho mọi nhánh từ chối.
Tham khảo RFC 8693 mục 2 và 4.1, RFC 9068 mục 2, RFC 8725 mục 3.
```

**D3. Ràng buộc token với chứng chỉ, TS-06, TS-07 (G4)**

```text
Đọc KE_HOACH_GAP.md và services/sts, services/order. Nhánh dung/cnf-ts07.
STS thêm cnf.x5t#S256 (RFC 8705 mục 3.1): lấy Hash SHA-256 dạng hex của chứng chỉ Order trong XFCC, đổi sang base64url không có dấu =. Order nhận 401 invalid_token thì đổi token lại đúng một lần rồi gọi lại, lần hai vẫn lỗi thì báo lỗi.
Chạy tests/ts07.sh ở cả AUTH_MODE=service, bearer, cnf: An 200, Bình 403 do OPA, Chi dừng ở STS; ở chế độ service cả ba đều đọc được, đây là đối chứng.
tests/ts06.sh: (a) chứng chỉ không kèm khóa riêng và chứng chỉ từ trust domain lạ; (b) Billing dùng token của Order bị 401, pod cùng SPIFFE ID của Order nhưng chứng chỉ khác dùng lại token bị 401, và cùng ca đó ở chế độ bearer thì lọt.
Lưu kết quả vào evidence/ts06 và evidence/ts07, chỉ ghi claim đã che, không ghi token.
```

**D4. Đo và bảng truy vết (G5)**

```text
Đọc KE_HOACH_GAP.md và evidence/. Nhánh dung/measure.
Dùng k6 đo Order đọc S01 ở bốn bản: baseline, service, bearer, cnf. Cùng máy, cùng mức đồng thời, 3 lượt x 100 yêu cầu sau khi chạy nóng. Đo riêng bước đổi token. Xuất CSV, tính p50, p95, tỷ lệ lỗi, vẽ biểu đồ; ghi cấu hình máy và phiên bản.
Lập report/truy_vet.md: T1–T7, SR, CR, cơ chế, TS, kết quả, đường dẫn evidence. Dòng nào chưa có log thì ghi "chưa kiểm chứng", gồm phép phát lại JWT-SVID của TS-06.
```

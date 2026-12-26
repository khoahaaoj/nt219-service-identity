# NT219 · Đề tài 26: danh tính mật mã cho dịch vụ cloud-native

Nhóm: Hà Nhật Khoa, Nguyễn Tấn Dũng.

Ba dịch vụ Order, Inventory, Billing chạy trên k3s. Order được đọc bản ghi kho S01. Billing có danh tính hợp lệ nhưng không được đọc.

## Thứ tự làm

Chỉ sang bước sau khi bước trước có log thật.

- G0: Inventory đọc được SPIFFE ID của bên gọi qua mTLS.
- G1: OPA xét quyền, Inventory thực thi. OPA lỗi thì từ chối.
- G2: Vault Transit và mã hóa S01 bằng AES-256-GCM.
- G3: cấp, xoay và thu hồi chứng chỉ.
- G4: Order gọi thay người dùng (F8, RFC 8693).
- G5: đo p50/p95 và viết báo cáo.

## Chạy

Cần Linux có Docker và [k3s](https://docs.k3s.io/quick-start).

```bash
deploy/up.sh      # build, dựng SPIRE và Vault, cấp SPIFFE ID, triển khai Order, Inventory, Billing
tests/ts01.sh     # danh tính giữ nguyên khi đổi pod và IP, không có SVID thì bị chặn
tests/ts03.sh     # Billing bị từ chối, giả header không lọt, OPA chết thì từ chối
tests/ts04.sh     # sửa hoặc tráo bản mã, Billing xin mở khóa, Vault bị niêm phong
```

Kết quả từng lượt nằm trong `evidence/`. Test không cần cụm:

```bash
python3 -m venv .venv && .venv/bin/pip install -r services/inventory/requirements.txt pytest
.venv/bin/pytest services/inventory
opa test policies
```

Mỗi pod có Envoy giữ SVID và nói mTLS. Inventory hỏi OPA chạy cùng pod. Order và Billing hiện là container tạm để script gọi thử.

## Vault

Mỗi bản ghi có một DEK riêng, mã hóa bằng AES-256-GCM. KEK `inventory-kek` nằm trong Vault Transit và không xuất ra được. Envoy của Inventory mở mTLS tới Vault bằng SVID, Vault chỉ cấp token cho `spiffe://shop.test/inventory`.

- **Unseal key và root token** nằm ở `~/.config/nt219/vault-init.json`, ngoài repo. Mất tệp này là mất KEK, tức mất dữ liệu.
- **Chạy lại `deploy/vault.sh`** khi máy vừa khởi động, vì Vault tự niêm phong; hoặc khi CA của SPIRE đã xoay, vì Vault giữ một bản sao trust bundle. Quên thì Inventory trả 503, không lộ dữ liệu.
- **CA của SPIRE** mặc định sống 24 giờ: CA kế tiếp vào bundle từ giờ thứ 12, bắt đầu ký từ giờ thứ 20 (mã nguồn 1.17.0: [slot.go](https://github.com/spiffe/spire/blob/v1.17.0/pkg/server/ca/manager/slot.go), [lifetime.go](https://github.com/spiffe/spire/blob/v1.17.0/pkg/server/ca/lifetime.go)). Chạy `vault.sh` trong khoảng đó thì không gián đoạn.
- **Common Name:** Vault Cert Auth lấy CN làm tên alias và báo lỗi khi CN trống, mà SVID mặc định để trống CN. Vì vậy entry SPIRE có thêm tên DNS, SPIRE lấy tên này làm CN. Quyền vẫn xét theo URI SAN.
- **Giới hạn:** một unseal key do một người giữ; audit log ra stdout của pod nên mất khi pod bị xóa; token Vault là bearer, sống 15 phút trong bộ nhớ app.

## API đối chứng

```text
GET /inventory/S01 → 200 → {"sku": "S01", "quantity": 7}
```

## Phân công dự kiến

| Người | Phần việc |
|---|---|
| Khoa | Inventory, k3s, SPIRE, kiểm token ủy quyền, mã hóa S01 |
| Dũng | Order, Billing, luật OPA, đổi token, log và đo độ trễ |
| Cả hai | Ghép mTLS, Vault, luồng F8, báo cáo |

## Quy ước

- Mỗi phần việc làm trên một nhánh riêng, người còn lại xem rồi mới gộp vào `main`.
- Không commit khóa riêng, token hay secret.
- Chỉ ghi "đã chạy" hay "đã đo" khi có log thật.

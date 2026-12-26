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
deploy/up.sh      # build, dựng SPIRE, cấp SPIFFE ID, triển khai Order, Inventory, Billing
tests/ts01.sh     # danh tính giữ nguyên khi đổi pod và IP, không có SVID thì bị chặn
tests/ts03.sh     # Billing bị từ chối, giả header không lọt, OPA chết thì từ chối
```

Kết quả từng lượt nằm trong `evidence/`. Test không cần cụm:

```bash
python3 -m venv .venv && .venv/bin/pip install -r services/inventory/requirements.txt pytest
.venv/bin/pytest services/inventory
opa test policies
```

Mỗi pod có Envoy giữ SVID và nói mTLS. Inventory hỏi OPA chạy cùng pod. Order và Billing hiện là container tạm để script gọi thử.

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

# NT219 · Đề tài 26: danh tính mật mã cho dịch vụ cloud-native

Nhóm: Hà Nhật Khoa, Nguyễn Tấn Dũng.

Ba dịch vụ Order, Inventory, Billing chạy trên k3s. Order được đọc bản ghi kho S01. Billing có danh tính hợp lệ nhưng không được đọc.

Quyết định thiết kế và thứ tự cổng G0–G5: xem [CLAUDE.md](CLAUDE.md).

## Trạng thái

Chưa có mã nguồn dịch vụ. Việc đầu tiên là bản đối chứng (baseline).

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

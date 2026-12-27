# NT219 · Đề tài 26: danh tính mật mã cho dịch vụ cloud-native

Nhóm: Hà Nhật Khoa, Nguyễn Tấn Dũng.

Ba dịch vụ Order, Inventory (kho) và Billing chạy trên k3s. Order được đọc bản ghi kho `S01`. Billing có danh tính thật nhưng không được đọc.

- Bài toán, lịch, việc của từng người, quy ước chung: [KE_HOACH_GAP.md](KE_HOACH_GAP.md)
- Đề xuất: [25520854_25520368.pdf](25520854_25520368.pdf)

## Cài lần đầu

Cần máy Linux có git, python3, openssl và Docker. Gõ `docker ps` không cần sudo mà chạy được là ổn.

Cài [k3s](https://docs.k3s.io/quick-start). Máy đã có k3s thì bỏ qua bước này:

```bash
curl -sfL https://get.k3s.io | sh -
```

Kiểm tra, thấy `Ready` là được:

```bash
sudo k3s kubectl get nodes
```

Lấy code:

```bash
git clone https://github.com/khoahaaoj/nt219-service-identity.git && cd nt219-service-identity
```

## Chạy

Dựng toàn bộ: build image, SPIRE, Vault, rồi Order, Inventory, Billing. Lần đầu phải tải image nên hơi lâu. Chạy lại bao nhiêu lần cũng được.

```bash
deploy/up.sh
```

Xong sẽ thấy `order` 2/2, `billing` 2/2, `inventory` 3/3, đều `Running`.

Chạy các bài thử. Mỗi bài gần cuối phải có dòng `RESULT: PASS`, và tự lưu kết quả vào `evidence/`.

| Lệnh | Thử cái gì |
|---|---|
| `tests/ts01.sh` | Đổi pod, đổi IP vẫn nhận ra Order. Pod không có chứng chỉ thì bị chặn. |
| `tests/ts03.sh` | Billing bị từ chối, giả header không lọt, tắt OPA thì từ chối hết. |
| `tests/token_check.sh` | Inventory phân biệt An, Bình, Chi qua token; token hỏng, token của dịch vụ khác hay của chứng chỉ khác đều bị từ chối. |
| `tests/ts04.sh` | Sửa hoặc tráo dữ liệu đã mã hóa, Billing xin mở khóa, Vault bị niêm phong. |

Test không cần cụm (`opa test` cần cài [OPA](https://www.openpolicyagent.org/docs)):

```bash
python3 -m venv .venv && .venv/bin/pip install -r services/inventory/requirements.txt pytest
.venv/bin/pytest services/inventory
opa test policies
```

## Khi gặp lỗi

| Thấy gì | Làm gì |
|---|---|
| Inventory trả 503 | Chạy `deploy/vault.sh`. Hay gặp sau khi khởi động lại máy, hoặc khi cụm chạy quá 20 giờ. |
| Đang build mà báo `network is unreachable` | Mạng chập chờn, chạy lại `deploy/up.sh`. |
| Pod không lên | Xem `sudo k3s kubectl -n shop get pods` rồi gửi cho người kia. |

## Thứ tự làm

Bước trước có log thật thì mới sang bước sau.

- G0: Inventory đọc được danh tính (SPIFFE ID) của bên gọi qua mTLS.
- G1: OPA quyết định, Inventory thực hiện. OPA lỗi thì từ chối.
- G2: Vault Transit, và mã hóa S01 bằng AES-256-GCM.
- G3: cấp, đổi và thu hồi chứng chỉ.
- G4: Order gọi thay người dùng (F8, RFC 8693).
- G5: đo p50/p95 và viết báo cáo.

Mỗi pod có một Envoy giữ chứng chỉ (SVID) và nói mTLS thay cho app. Inventory hỏi OPA chạy trong cùng pod. Order và Billing hiện là container tạm, để script có chỗ gọi thử.

## Vault

Mỗi bản ghi có một khóa dữ liệu (DEK) riêng, mã hóa bằng AES-256-GCM. Khóa chính (KEK) tên `inventory-kek` nằm trong Vault Transit và không xuất ra được. Envoy của Inventory mở mTLS tới Vault bằng SVID, và Vault chỉ cấp token cho `spiffe://shop.test/inventory`.

- **Unseal key và root token** nằm ở `~/.config/nt219/vault-init.json`, ngoài repo. Mỗi máy có một file riêng. Không gửi, không commit, không xóa: mất file này là mất KEK, tức mất dữ liệu.
- **Khi nào chạy lại `deploy/vault.sh`:** sau khi khởi động lại máy, vì Vault tự niêm phong; và khi CA của SPIRE đã đổi, vì Vault giữ một bản sao trust bundle. Quên thì Inventory trả 503, không lộ dữ liệu.
- **CA của SPIRE** mặc định sống 24 giờ. CA kế tiếp vào bundle từ giờ thứ 12 và bắt đầu ký từ giờ thứ 20 (mã nguồn 1.17.0: [slot.go](https://github.com/spiffe/spire/blob/v1.17.0/pkg/server/ca/manager/slot.go), [lifetime.go](https://github.com/spiffe/spire/blob/v1.17.0/pkg/server/ca/lifetime.go)). Chạy `vault.sh` trong khoảng đó thì không bị gián đoạn.
- **Common Name:** Vault Cert Auth lấy CN làm tên alias và báo lỗi khi CN trống, mà SVID mặc định để trống CN. Vì vậy entry SPIRE có thêm tên DNS, SPIRE chép tên này vào CN. Quyền vẫn xét theo URI SAN, không xét theo CN.
- **Giới hạn:** một unseal key do một người giữ; audit log ghi ra stdout của pod nên mất khi pod bị xóa; token Vault là loại ai cầm cũng dùng được, sống 15 phút trong bộ nhớ app.

## API của Inventory

```text
GET /inventory/S01 → 200 → {"sku": "S01", "quantity": 7}
```

## Quy ước

- Mỗi việc một nhánh. Người kia xem rồi mới gộp vào `main`.
- Docstring, comment, commit và pull request viết tiếng Anh. README và kế hoạch viết tiếng Việt.
- Không commit khóa riêng, token hay secret.
- Chỉ ghi "đã test", "đã đo" khi có log thật.

# CLAUDE.md – Môn Mật mã học (NT219) và Đề tài 26

Thư mục này chứa bài lab theo tuần và đồ án Đề tài 26 trong `project/`.
Nhóm: Hà Nhật Khoa và Nguyễn Tấn Dũng, lớp NT219.R11.ANTN.2026.

## Cách làm việc với nhóm

- Trả lời bằng tiếng Việt, giữ thuật ngữ tiếng Anh khi cần.
- Với sự kiện phụ thuộc phiên bản (công cụ, RFC, tham số mặc định), dẫn tài liệu chính thức có link.
- Dạy code từng phần nhỏ. Giải thích cú pháp Python mới trước, để Khoa tự viết, rồi mới review. Không viết hộ cả bài khi chưa được yêu cầu.
- Khi chỉ được hỏi kiến thức thì không sửa tệp nào. Khi được yêu cầu sửa, giữ nguyên bản gốc và sửa đúng phạm vi.
- Trước khi đề xuất đổi PDF hoặc kế hoạch, nêu lý do, ảnh hưởng, chi phí tích hợp và cách nghiệm thu.
- Không tuyên bố đã test, đã đo hay đã triển khai nếu không có log hoặc output thật.
- Không giảm phạm vi vì deadline, nhưng cũng không thêm độ phức tạp chỉ để trông hiện đại.
- Cả hai thành viên phải hiểu toàn bộ kiến trúc, không chỉ phần mình viết.
- Không đọc, sao chép hay sửa khóa riêng (ví dụ `toilagoat_pri.pem`). Không commit khóa hay secret.

## Thứ bậc nguồn của Đề tài 26

1. Đề `project/Topic_26_..._Revised.docx` và `project/Cryptography_and_Applications_Project_Guideline.docx`.
2. Đề xuất đã nộp `project/25520854_25520368.pdf` (cam kết của nhóm).
3. Kế hoạch tuần 13–16 (bản chính là Google Doc https://docs.google.com/document/d/17-_2LzYAyeaonQZGV0mvE7zfG6KkbFmJ2CywY33AGpk/edit, mới hơn tệp `.docx` cục bộ), `BUOI_0_DE_TAI_26.md`, `KIEN_THUC_VA_TAI_LIEU_DE_TAI_26.md`, ghi chú `Kiến thức/` (do nhóm và trợ lý soạn, không phải yêu cầu của thầy).

Bản phản biện đầy đủ: Claude Doc https://claude.ai/artifact/N9tMRzUEEdYUkGaXg7nPv5 là bản chính; `project/PHAN_BIEN_VA_KE_HOACH_DE_TAI_26.md` là bản xuất, sửa thì đồng bộ cả hai.

## Đã chốt (lựa chọn của nhóm, chưa được thầy phê duyệt riêng)

- Profile P1: k3s. P2 (Lambda) chỉ so sánh lý thuyết.
- SPIFFE/SPIRE, mTLS TLS 1.3, OPA (default deny), Vault Transit, AES-256-GCM envelope encryption.
- Ba dịch vụ Order, Inventory, Billing; bản ghi S01; có baseline tin mạng nội bộ để đối chứng.
- 6 track thực nghiệm chính: A, B, C, E, F, H (chốt 22/12/2026 theo kế hoạch). PDF ghi F là mở rộng, nên báo cáo phải nêu thay đổi này.
- Ngày 21/12/2026: thêm một luồng delegation F8 tối thiểu theo RFC 8693. STS nhỏ viết bằng Python (PyJWT, không tự viết primitive), Order xác thực với STS bằng mTLS (`tls_client_auth`, RFC 8705), token `at+jwt` ES256 theo RFC 9068 có `sub`, `act.sub`, `client_id`, `aud`, `scope`, `exp` ngắn, `jti`. Inventory so `act.sub` với SPIFFE ID trên kênh mTLS rồi hỏi OPA. Không dùng Keycloak. Thiết kế ở mục 8 của bản phản biện.
- Ngày 21/12/2026: token F8 có `cnf.x5t#S256` (RFC 8705 §3), tức SHA-256 của DER chứng chỉ lá của Order, mã hóa base64url không padding. Inventory so giá trị này với chứng chỉ trên kênh mTLS, sai thì trả 401 `invalid_token`. Order đổi lại token khi SVID xoay. TS-06b dùng phép thử phát lại token này. Làm F8 bản bearer trước, bật `cnf` sau để có đối chứng.
- TS-06 (chốt 22/12/2026): giữ dòng phát lại JWT-SVID của PDF trong bảng truy vết, ghi chưa kiểm chứng (Inventory không nhận JWT-SVID). Thêm TS-06a (chứng chỉ không có khóa riêng, chứng chỉ từ trust domain lạ) và TS-06b (phát lại token F8 có `cnf`).
- Mọi tài liệu phải ghi rõ 6 track và F8 là lựa chọn của nhóm. Theo Khoa (22/12/2026), thầy nói làm cách nào cũng được, miễn triển khai được. Nhóm muốn làm tốt nhất: đúng, chạy được, có log làm bằng chứng.
- Ngày trong kế hoạch cũ (hạn nội bộ 03/01/2027, báo cáo tuần 16) chưa phải hạn chính thức.

## Thứ tự cổng nghiệm thu

Chỉ sang cổng sau khi cổng trước có log thật.

- G0: danh tính đến được app (spike Envoy sidecar hay Python TLS để Inventory đọc SPIFFE ID bên gọi).
- G1: OPA, Inventory làm PEP, fail-closed.
- G2: Vault và AES-256-GCM (nonce, AAD, tag).
- G3: vòng đời credential (cấp, xoay, thu hồi).
- G4: delegation F8 và TS-07.
- G5: đo p50/p95 và báo cáo.

## Sự kiện kỹ thuật cần nhớ (kiểm lại nếu đã cũ, tra 12/2026)

- uvicorn 0.58.0 không đưa chứng chỉ client vào ASGI scope, nên FastAPI chạy trên uvicorn không tự đọc được SPIFFE ID bên gọi.
- SPIRE mặc định: X.509-SVID 1h, JWT-SVID 5m, CA 24h, agent xoay ở nửa vòng đời.
- Vault SPIFFE auth chỉ có bản Enterprise. Bản Community dùng Cert Auth (`allowed_uri_sans`) hoặc JWT Auth.
- `spiffe-tls` 0.5.2 vẫn ghi experimental. Keycloak delegation với `actor_token` vẫn là Preview.

## Trạng thái hiện tại

Ngày 21/12/2026 chưa có mã nguồn, cấu hình hay log nào cho Đề tài 26, nên chưa phần nào được coi là xong.

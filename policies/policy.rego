package inventory

# Không có luật nào cho phép thì từ chối
default allow := false

# Order được đọc bản ghi S01
allow if {
    input.caller == "spiffe://shop.test/order"
    input.action == "read"
    input.resource == "S01"
}

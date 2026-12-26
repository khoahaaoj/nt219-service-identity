package inventory

# Deny unless a rule allows it
default allow := false

# Order may read record S01
allow if {
    input.caller == "spiffe://shop.test/order"
    input.action == "read"
    input.resource == "S01"
}

# Access policy of the Inventory service.
#
# The service sends three input fields:
#   caller    SPIFFE ID taken from the verified client certificate, never from the request itself
#   action    what the caller wants to do, for example "read"
#   resource  the SKU
#
# It then reads data.inventory.allow. Tests: opa test policies/
package inventory

# Default deny: a caller, action or resource that no rule names is refused
default allow := false

# Order may read record S01. All three conditions must hold.
allow if {
    input.caller == "spiffe://shop.test/order"
    input.action == "read"
    input.resource == "S01"
}

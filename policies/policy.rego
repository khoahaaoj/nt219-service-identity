# Access policy of the Inventory service.
#
# The service sends these input fields:
#   caller    SPIFFE ID taken from the verified client certificate, never from the request itself
#   action    what the caller wants to do, for example "read"
#   resource  the SKU
#   subject   the user, from a verified delegation token; absent if the service checks no token
#   scope     what that token allows, separated by spaces; absent together with subject
#
# It then reads data.inventory.allow. Tests: opa test policies/
package inventory

# Default deny: a caller, action or resource that no rule names is refused
default allow := false

# The request comes from a user through a service, even if the subject turns out to be empty
delegated if "subject" in object.keys(input)

# Without a user (mode "service"): Order may read record S01. All conditions must hold.
allow if {
    not delegated
    input.caller == "spiffe://shop.test/order"
    input.action == "read"
    input.resource == "S01"
}

# Records each user may read. Chi is not listed, so Chi may read nothing.
readable := {
    "user:an": {"S01"},
    "user:binh": {"S02"},
}

# With a user (modes "bearer" and "cnf"): Order may act for users, within the scope of the token,
# and only on records the user may read. Order's own right to S01 does not count here.
allow if {
    delegated
    input.caller == "spiffe://shop.test/order"
    input.action == "read"
    "inventory:read" in split(input.scope, " ")
    input.resource in readable[input.subject]
}

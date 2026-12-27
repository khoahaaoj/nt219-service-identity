# Tests for policy.rego. Run: opa test policies/
package inventory_test

import data.inventory

# The one request the policy allows
test_order_can_read_s01 if {
    inventory.allow with input as {
        "caller": "spiffe://shop.test/order",
        "action": "read",
        "resource": "S01",
    }
}

# A valid service without permission. "== false" also proves the default exists.
test_billing_is_denied if {
    inventory.allow == false with input as {
        "caller": "spiffe://shop.test/billing",
        "action": "read",
        "resource": "S01",
    }
}

# A missing field must not match any rule
test_missing_caller_is_denied if {
    inventory.allow == false with input as {
        "action": "read",
        "resource": "S01",
    }
}

# Order's permission covers neither another SKU nor another action
test_order_is_denied_outside_its_scope if {
    not inventory.allow with input as {"caller": "spiffe://shop.test/order", "action": "read", "resource": "S02"}
    not inventory.allow with input as {"caller": "spiffe://shop.test/order", "action": "write", "resource": "S01"}
}

# IDs are compared in full, not by prefix
test_similar_name_is_denied if {
    not inventory.allow with input as {"caller": "spiffe://shop.test/order-evil", "action": "read", "resource": "S01"}
}

# Build the input for a user acting through a service
via(caller, subject, scope, resource) := {
    "caller": sprintf("spiffe://shop.test/%s", [caller]),
    "action": "read",
    "resource": resource,
    "subject": subject,
    "scope": scope,
}

# Each user reads only the records listed for them
test_users_read_their_own_records if {
    inventory.allow with input as via("order", "user:an", "inventory:read", "S01")
    inventory.allow with input as via("order", "user:binh", "order:create inventory:read", "S02")
}

# Order may read S01 by itself, but that must not help a user who may not
test_user_is_denied_what_order_could_read if {
    inventory.allow == false with input as via("order", "user:binh", "inventory:read", "S01")
    inventory.allow == false with input as via("order", "user:chi", "inventory:read", "S01")
    inventory.allow == false with input as via("order", "user:an", "inventory:read", "S02")
}

# The user has the right, but the token does not carry it
test_scope_is_required if {
    inventory.allow == false with input as via("order", "user:an", "order:create", "S01")
    inventory.allow == false with input as via("order", "user:an", "inventory:readall", "S01")
    inventory.allow == false with input as object.remove(via("order", "user:an", "", "S01"), ["scope"])
}

# Only Order may act for users
test_other_service_cannot_act_for_a_user if {
    inventory.allow == false with input as via("billing", "user:an", "inventory:read", "S01")
}

# An empty subject is still a delegated request, so it must not fall back to Order's own right
test_empty_subject_does_not_fall_back_to_order if {
    inventory.allow == false with input as via("order", "", "inventory:read", "S01")
    inventory.allow == false with input as via("order", null, "inventory:read", "S01")
}

# Acting for a user gives no right to change records
test_delegated_write_is_denied if {
    inventory.allow == false with input as object.union(via("order", "user:an", "inventory:read", "S01"), {"action": "write"})
}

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

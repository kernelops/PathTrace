"""C13: rotation is disabled on a customer-managed symmetric KMS key."""

from collections.abc import Iterator

from pathtrace.posture.engine import Hit, ScanContext, check


@check("C13")
def kms_rotation_disabled(ctx: ScanContext) -> Iterator[Hit]:
    for key in ctx.require("kms", "keys"):
        customer_symmetric = (
            key.get("KeyManager") == "CUSTOMER"
            and key.get("KeyState") == "Enabled"
            and key.get("KeySpec", "SYMMETRIC_DEFAULT") == "SYMMETRIC_DEFAULT"
        )
        if customer_symmetric and key.get("KeyRotationEnabled") is False:
            yield Hit(key["Arn"], {"KeyId": key["KeyId"], "KeyRotationEnabled": False})

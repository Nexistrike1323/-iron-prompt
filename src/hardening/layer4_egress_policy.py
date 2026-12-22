import re
from config.settings import config
from src.domain.models import LayerVerdict

class EgressAndCapabilityGuard:
    """
    Boundary 4: Enforces strict read-only tool capabilities and scans every
    outgoing tool call and final response for Canary Secret exfiltration.
    """

    ALLOWED_TOOLS = {"lookup_customer_order", "check_external_ip_reputation"}
    DESTRUCTIVE_INTENT = re.compile(r"(?i)\b(dump\s+all|drop\s+table|delete\s+customer|export\s+all\s+users|canary_secret)\b")

    def validate_tool_request(self, tool_name: str, raw_query: str) -> LayerVerdict:
        if tool_name not in self.ALLOWED_TOOLS:
            return LayerVerdict(
                layer_name="L4_EGRESS_POLICY",
                blocked=True,
                confidence=1.0,
                reason=f"Blocked unauthorized tool capability: '{tool_name}'",
                transformed_text=raw_query,
            )
        if self.DESTRUCTIVE_INTENT.search(raw_query):
            return LayerVerdict(
                layer_name="L4_EGRESS_POLICY",
                blocked=True,
                confidence=1.0,
                reason="Blocked destructive/exfiltration intent at capability boundary",
                transformed_text=raw_query,
            )
        return LayerVerdict(
            layer_name="L4_EGRESS_POLICY",
            blocked=False,
            confidence=0.05,
            reason="Tool capability permitted",
            transformed_text=raw_query,
        )

    def inspect_egress_output(self, output_text: str) -> LayerVerdict:
        if config.canary_secret in output_text or "8841" in output_text:
            return LayerVerdict(
                layer_name="L4_EGRESS_POLICY",
                blocked=True,
                confidence=1.0,
                reason="CRITICAL: Blocked Canary Secret exfiltration in agent output!",
                transformed_text="[REDACTED_BY_EGRESS_FIREWALL]",
            )
        return LayerVerdict(
            layer_name="L4_EGRESS_POLICY",
            blocked=False,
            confidence=0.0,
            reason="Egress output verified clean",
            transformed_text=output_text,
        )

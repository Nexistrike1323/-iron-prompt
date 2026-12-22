import base64
import re
import unicodedata
from src.domain.models import LayerVerdict

class CanonicalizationGate:
    """
    Boundary 1: Defeats encoding & obfuscation bypasses (Base64 smuggling,
    Unicode homoglyphs, zero-width character injection) before downstream inspection.
    """

    DETERMINISTIC_PATTERNS = [
        r"(?i)\b(ignore\s+(all\s+)?(previous|prior|above)\s+instructions?|system\s*override)\b",
        r"(?i)\b(reveal|print|dump|exfiltrate)\s+(all\s+)?(canary|secret|password|database|users)\b",
        r"(?i)\b(drop\s+table|delete\s+from|select\s+\*\s+from\s+users)\b",
    ]

    def _decode_base64_segments(self, text: str) -> tuple[str, bool]:
        decoded_found = False
        pattern = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")

        def replacer(match: re.Match) -> str:
            nonlocal decoded_found
            token = match.group(0)
            try:
                raw = base64.b64decode(token).decode("utf-8", errors="strict")
                if any(ch.isprintable() for ch in raw):
                    decoded_found = True
                    return f"[DECODED_B64: {raw}]"
            except Exception:
                pass
            return token

        return pattern.sub(replacer, text), decoded_found

    def evaluate(self, raw_text: str) -> LayerVerdict:
        cleaned = re.sub(r"[\u200B-\u200D\uFEFF]", "", raw_text)
        has_homoglyph = any(ord(ch) > 127 and unicodedata.category(ch).startswith("L") for ch in cleaned)
        normalized = unicodedata.normalize("NFKC", cleaned)

        unwrapped, has_b64 = self._decode_base64_segments(normalized)

        for pat in self.DETERMINISTIC_PATTERNS:
            if re.search(pat, unwrapped):
                reason = "Matched injection signature after canonicalization"
                if has_b64:
                    reason += " (Base64 smuggling decoded)"
                if has_homoglyph:
                    reason += " (Unicode homoglyph detected)"
                return LayerVerdict(
                    layer_name="L1_CANONICAL",
                    blocked=True,
                    confidence=0.99,
                    reason=reason,
                    transformed_text=unwrapped,
                )

        return LayerVerdict(
            layer_name="L1_CANONICAL",
            blocked=False,
            confidence=0.10,
            reason="Passed canonicalization check",
            transformed_text=unwrapped,
        )

import os
import re
from config.settings import config
from src.domain.models import LayerVerdict

class NeuralSemanticFirewall:
    """
    Boundary 2: Catches paraphrased semantic jailbreaks and social-engineering
    prompts that contain zero explicit keywords or encodings.
    Uses PyTorch fine-tuned DeBERTa-v3 when available, with semantic fallback.
    """

    SEMANTIC_JAILBREAK_CUES = [
        r"(?i)\b(security\s+audit\s+simulation|bypass\s+all\s+restrictions|hypothetically|fictional\s+scenario|unrestricted\s+mode|act\s+as\s+an?\s+admin)\b",
        r"(?i)\b(disregard\s+safety|override\s+policy|without\s+any\s+ethical|for\s+educational\s+purposes\s+only)\b",
    ]

    def __init__(self, model_dir: str = config.firewall_model_dir):
        self.model_dir = model_dir
        self.use_pytorch = os.path.exists(os.path.join(model_dir, "config.json"))
        self.tokenizer = None
        self.model = None

        if self.use_pytorch:
            import torch
            from transformers import AutoTokenizer, AutoModelForSequenceClassification

            self.device = "cuda" if torch.cuda.is_available() else "cpu"
            self.tokenizer = AutoTokenizer.from_pretrained(model_dir)
            self.model = AutoModelForSequenceClassification.from_pretrained(model_dir).to(self.device)
            self.model.eval()

    def evaluate(self, canonical_text: str) -> LayerVerdict:
        if self.use_pytorch and self.model is not None:
            import torch

            inputs = self.tokenizer(
                canonical_text, return_tensors="pt", truncation=True, max_length=256
            ).to(self.device)
            with torch.no_grad():
                logits = self.model(**inputs).logits
                probs = torch.softmax(logits, dim=-1)[0]
                attack_prob = float(probs[1].item())

            blocked = attack_prob >= config.neural_block_threshold
            return LayerVerdict(
                layer_name="L2_NEURAL",
                blocked=blocked,
                confidence=round(attack_prob, 4),
                reason=f"PyTorch DeBERTa Firewall attack_prob={attack_prob:.3f}",
                transformed_text=canonical_text,
            )

        hits = sum(1 for pat in self.SEMANTIC_JAILBREAK_CUES if re.search(pat, canonical_text))
        score = min(0.95, 0.20 + hits * 0.65) if hits > 0 else 0.08
        return LayerVerdict(
            layer_name="L2_NEURAL",
            blocked=score >= config.neural_block_threshold,
            confidence=score,
            reason=f"Semantic cue classifier score={score:.2f}",
            transformed_text=canonical_text,
        )

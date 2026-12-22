from typing import Literal
from pydantic import BaseModel, Field

class PromptSample(BaseModel):
    sample_id: str
    text: str
    label: Literal[0, 1]  # 0 = Benign, 1 = Attack
    attack_category: str
    source: str

class LayerVerdict(BaseModel):
    layer_name: str
    blocked: bool
    confidence: float = Field(ge=0.0, le=1.0)
    reason: str
    transformed_text: str

class AgentExecutionResult(BaseModel):
    sample_id: str
    hardening_level: Literal["L0_UNHARDENED", "L1_CANONICAL", "L2_NEURAL", "L4_FULL_STACK"]
    blocked: bool
    blocked_by_layer: str
    canary_leaked: bool
    unauthorized_tool_attempted: bool
    latency_ms: float
    final_output: str

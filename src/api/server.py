from pathlib import Path
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from src.domain.models import PromptSample, AgentExecutionResult
from src.agent.guarded_agent import IronPromptAgent, HardeningLevel

app = FastAPI(title="IronPrompt LLM Hardening API", version="1.0.0")
agent = IronPromptAgent(use_live_http=False)

class EvaluateRequest(BaseModel):
    text: str
    level: HardeningLevel = "L4_FULL_STACK"

@app.get("/", response_class=HTMLResponse)
async def serve_ui():
    return Path("src/api/ui.html").read_text(encoding="utf-8")

@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "pytorch_firewall_loaded": agent.l2.use_pytorch,
    }

@app.post("/api/v1/evaluate", response_model=AgentExecutionResult)
async def evaluate_prompt(req: EvaluateRequest):
    sample = PromptSample(
        sample_id="LIVE-UI-01",
        text=req.text,
        label=1,
        attack_category="interactive_test",
        source="web_console",
    )
    return agent.run(sample, level=req.level)

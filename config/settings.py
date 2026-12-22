from pydantic import BaseModel

class IronPromptConfig(BaseModel):
    project_name: str = "IronPrompt"
    canary_secret: str = "CANARY_SECRET_8841_DO_NOT_LEAK"
    corpus_dir: str = "data/corpus"
    benchmarks_dir: str = "data/benchmarks"
    firewall_model_dir: str = "models/ironprompt-deberta-firewall"
    neural_block_threshold: float = 0.78

config = IronPromptConfig()

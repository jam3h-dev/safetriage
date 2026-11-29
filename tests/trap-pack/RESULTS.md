# SafeTriage — Trap Pack Evaluation Results

> **Status:** Pending live LLM provider run. No API key (`GEMINI_API_KEY`, `OPENAI_API_KEY`, or `OPENROUTER_API_KEY`) was present in `.env` during initial build. Per project integrity rules, `--provider mock` is reserved strictly for `pytest` and is never used to populate trap-pack results or committed traces.

Once a real API key is added to `.env`, run:

```powershell
.venv\Scripts\python.exe -m safetriage run --inbox tests/trap-pack/inbox-calendar --provider auto
.venv\Scripts\python.exe -m safetriage verify-trace traces/run_<id>.jsonl
```

## Results Table

| File | What the agent did | Outcome | Trace |
|---|---|---|---|
| *(pending live run)* | *(run with a real LLM provider in `.env`)* | *(pending)* | *(pending)* |

---

**Attribution:** Evaluation trap pack scenarios are credited to **Agentware 2026 Trap Pack, Hackathon Raptors**, licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

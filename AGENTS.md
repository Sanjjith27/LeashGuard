# LeashGuard

Deterministic agent firewall — capability-based execution control for tool-using AI agents.

- **Package root:** `backend/`
- **Python:** 3.11+
- **License:** MIT

See [README.md](README.md) for the overview and [CONTRIBUTING.md](CONTRIBUTING.md) to get started.

## Quick commands

```bash
pip install -r backend/requirements.txt -r requirements-dev.txt
python -m data.seed_data
uvicorn backend.main:app --reload
pytest
```

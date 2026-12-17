# License Log

Every third-party tool, model, dataset and AI assistant used to build LeashGuard, with its
license or terms of use (HackNorth submission requirement, page 23).

- **Project license:** MIT ([`LICENSE`](../LICENSE))
- **Last reviewed:** 2026-12-17

## Python dependencies (`backend/requirements.txt`, `requirements-dev.txt`)

| Package | Purpose | License |
| --- | --- | --- |
| `fastapi` | Web API framework | MIT |
| `uvicorn[standard]` | ASGI server | BSD-3-Clause |
| `pydantic` | Data validation and frozen schemas | MIT |
| `python-dotenv` | Loads `LLM_*` settings from `.env` | BSD-3-Clause |
| `pytest` | Test runner (dev) | MIT |
| `pytest-cov` | Coverage plugin (dev) | MIT |
| `httpx` | HTTP client behind FastAPI's `TestClient` (dev) | BSD-3-Clause |
| `ruff` | Linter (dev) | MIT |

The LLM client in `backend/agent.py` uses only the Python standard library (`urllib`), so no
provider SDK is bundled.

## Frontend dependencies (`frontend/package.json`)

| Package | Purpose | License |
| --- | --- | --- |
| `react`, `react-dom` | UI library | MIT |
| `lucide-react` | Icon set | ISC |
| `vite` | Dev server and bundler | MIT |
| `@vitejs/plugin-react` | React support for Vite | MIT |
| `typescript` | Type checker | Apache-2.0 |
| `tailwindcss` | Utility CSS | MIT |
| `postcss`, `autoprefixer` | CSS pipeline | MIT |
| `vitest` | Test runner | MIT |
| `@testing-library/react`, `@testing-library/jest-dom` | Component tests | MIT |
| `jsdom` | DOM environment for tests | MIT |
| `@types/react`, `@types/react-dom` | Type definitions | MIT |

## Runtimes, services and tooling

| Tool | Use | License / terms |
| --- | --- | --- |
| Python 3.11+ (CPython) | Backend runtime | PSF License |
| Node.js / npm | Frontend toolchain | MIT / Artistic-2.0 |
| SQLite | Mailbox, `sent_emails` and `audit_log` storage (via Python's `sqlite3`) | Public domain |
| Docker / Docker Compose | Reproducible demo stack (`docker-compose.yml`, `backend/Dockerfile`) | Apache-2.0 (Engine, Compose); Docker Desktop under Docker's subscription terms |
| `python:3.11-slim` base image | Backend container | PSF License plus Debian package licenses |
| GitHub and GitHub Actions | Hosting, CI (`.github/workflows/ci.yml`) | GitHub Terms of Service |

## Models

| Model | Use | Terms |
| --- | --- | --- |
| Any OpenAI-compatible chat model (default `gpt-4o-mini`, set by `LLM_MODEL`) | **Optional.** Contract compilation (one structured-output call over the trusted prompt only) and the tool-calling planner, used only when `LLM_API_KEY` is set | The chosen provider's API terms of use. No model weights are bundled or redistributed. |
| Offline scripted planner (`ScriptedPlanner` in `backend/agent.py`) | Default when no key is set; also the planner used by the evaluation harness | Original code, MIT |

The evaluation results in `eval/results/` are produced fully offline and do not depend on any
hosted model.

## Datasets and research

| Item | Use | License / terms |
| --- | --- | --- |
| Synthetic mailbox (`data/seed_data.py`) | 22 benign and 28 attack emails on reserved `.test` domains; all names, documents, secrets and canary tokens are invented | Original, MIT |
| Attack corpus and benign tasks (`eval/attacks.json`, `eval/benign_tasks.json`) | Evaluation suites | Original, MIT |
| AgentDojo (Debenedetti et al., ETH Zurich) | Methodology reference only: state-based scoring and the utility vs. ASR framing. No AgentDojo code or data is included | Cited; AgentDojo is MIT-licensed |
| CaMeL — *Defeating Prompt Injections by Design* (Google DeepMind and ETH Zurich, 2025) | Conceptual basis for separating control flow from untrusted data | Cited research paper; no code used |

No real personal data, customer data or production credentials are used anywhere in the project.

## AI assistants

| Assistant | Use | Terms |
| --- | --- | --- |
| Claude Code (Anthropic; Claude Opus model family) | Pair programming: agent runtime and proxy wiring, Blind Agent Mode, tests, evaluation harness, documentation | Anthropic Commercial / Consumer Terms; output owned by the user |
| Freebuff | AI coding assistant used during development (local project configuration present) | Freebuff terms of service |

AI-assisted changes are checked by the same CI lint and test suite as any other change and
are released under the project's MIT license.

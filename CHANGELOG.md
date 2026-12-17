# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Repository scaffold: package layout, FastAPI skeleton, synthetic seed script, evaluation corpus
  placeholder and CI workflow.
- Frozen data contracts in `backend/schemas.py` (`IntentContract`, `DataPassport`,
  `ToolCallAudit`).
- Project policies: MIT license, security policy, Contributor Covenant code of conduct and the
  five-member contributing plan.
- Documentation for the architecture, threat model and roadmap.

### Planned

- Deterministic policy engine implementing rules R0–R5.
- Agent runtime with `read_email`, `search_emails` and `send_email` tools.
- Human-in-the-loop approval flow and live Attack Trail UI.
- Automated ASR / utility / latency benchmark harness.

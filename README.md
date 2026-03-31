# EXPLAINABLE MULTIMODAL AI FRAMEWORK FOR EARLY CYBERATTACK WARNING

Clean project layout for backend, frontend, docs, scripts, and manual tests.

## Project Structure

- `app/` - FastAPI backend modules
- `frontend/` - React + Vite dashboard
- `config/` - application settings
- `data/` - datasets
- `models/` - trained model artifacts
- `docs/` - implementation guides, reports, and validation docs
- `scripts/` - utility/training scripts
- `tests/manual/` - manual/integration test runners

## Run

Backend:

```powershell
uvicorn main:app --reload
```

To enable full Windows Security Event Log monitoring, start the terminal as Administrator before running the backend.
Without admin rights, the monitor automatically falls back to `System`/`Application` logs (limited mode).

Frontend:

```powershell
cd frontend
npm run dev
```

SHAP explainability is available in the live dashboard via `/api/v1/live-risk?include_explanation=true` and is generated continuously by the background monitor.

## Useful Commands

```powershell
python scripts/train_network_model.py
python tests/manual/quick_test_network.py
python tests/manual/comprehensive_test.py
python tests/manual/final_test.py
```

## Documentation

- Main quick start: `docs/QUICKSTART.md`
- Attack simulation docs: `docs/ATTACK_QUICK_START.md`, `docs/ATTACK_GUIDE.md`

## Runtime Artifacts

- `data/runtime/alerts.db` is generated at runtime by the backend.
- To remove it safely, stop backend first and run:

```powershell
Remove-Item .\data\runtime\alerts.db -Force
```

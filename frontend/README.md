# CyberAttack Early Warning System - Dashboard

Modern React dashboard for real-time cybersecurity monitoring.

## Features

- **Live Risk Monitoring**: Auto-refreshes every 5 seconds
- **Multi-Source Analysis**: Network, Log, and Threat Intelligence risk scores
- **Color-Coded Alerts**: Green (Safe), Yellow (Warning), Red (Critical)
- **SHAP Explanations**: Feature importance visualization for network predictions
- **Alert History**: View recent security alerts with details
- **Responsive Design**: Clean, modern UI built with Tailwind CSS

## Setup

### Install Dependencies

```bash
cd frontend
npm install
```

### Start Development Server

```bash
npm run dev
```

The dashboard will be available at: **http://localhost:5173**

### Build for Production

```bash
npm run build
```

## Requirements

- Node.js 18+ or npm
- Backend API running on http://127.0.0.1:8000

## API Endpoints Used

- `GET /api/v1/live-risk` - Live risk assessment
- `GET /api/v1/alerts` - Recent alerts

## Tech Stack

- React 18
- Vite
- Axios
- Tailwind CSS
- Functional components with hooks

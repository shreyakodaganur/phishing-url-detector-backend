# Phishing URL Detector Backend

Node.js + Express + TypeScript API with MongoDB persistence.

## Run locally

```bash
npm install
cp .env.example .env
docker compose up -d
npm run dev
```

The API runs at `http://localhost:5000`. It exposes:

- `GET /api/health`
- `POST /api/scans` with `{ "url": "https://example.com" }`
- `GET /api/scans` for the latest 20 saved scans

For MongoDB Atlas, set `MONGODB_URI` to your Atlas connection string.

## Test and build

```bash
npm test
npm run build
```

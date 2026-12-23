# Deployment

The React frontend is configured for GitHub Pages and is deployed by `.github/workflows/deploy-pages.yml`.

GitHub Pages hosts only the frontend. The FastAPI backend must run on a separate HTTPS host. Before a public assessment deployment, set the frontend API base URL to that backend and configure CORS for the Pages origin. The local development fallback remains `http://localhost:8000/api`.

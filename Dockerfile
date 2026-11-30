# Stage 1: Build Vite Frontend
FROM node:20-alpine AS frontend-builder
WORKDIR /app/frontend_new
COPY frontend_new/package*.json ./
RUN npm ci
COPY frontend_new/ ./
RUN npm run build

# Stage 2: Python FastAPI + Built SPA
FROM python:3.12-slim
WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8000

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/ ./backend/
COPY rules/ ./rules/
COPY run.py ./
COPY --from=frontend-builder /app/frontend_new/dist ./frontend_new/dist

RUN mkdir -p /app/data /app/reports

EXPOSE 8000

CMD ["sh", "-c", "uvicorn backend.api.main:app --host 0.0.0.0 --port ${PORT:-8000} --no-server-header"]

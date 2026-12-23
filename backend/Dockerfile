FROM python:3.12-slim
WORKDIR /srv/backend
COPY backend/requirements.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements.txt && useradd --system --uid 10001 cti && install -d -o cti /data
COPY backend/ .
COPY frontend/ /srv/frontend/
ENV DATA_DIR=/data FRONTEND_DIR=/srv/frontend PYTHONUNBUFFERED=1
USER cti

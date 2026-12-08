FROM node:22 AS frontend
WORKDIR /build
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim
WORKDIR /app
COPY requirements*.txt ./
RUN pip install --no-cache-dir -r requirements-aws.txt && python -m spacy download en_core_web_sm
RUN useradd --create-home dlp && mkdir /data && chown dlp /data
COPY backend/ backend/
COPY config/ config/
COPY --from=frontend /build/dist frontend/dist
USER dlp
ENV DLP_DATA=/data DLP_PRESIDIO=1
ENTRYPOINT ["python", "-m", "backend.app"]
CMD ["scan"]

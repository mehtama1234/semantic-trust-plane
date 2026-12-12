FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml README.md ./
COPY okf/ ./okf/
COPY ossie/ ./ossie/
COPY src/ ./src/

RUN pip install --no-cache-dir .

EXPOSE 8000

CMD ["uvicorn", "semantic_trust_plane.api:app", "--host", "0.0.0.0", "--port", "8000"]

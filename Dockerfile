FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY pyproject.toml .
COPY aegismesh/ ./aegismesh/
COPY verifier-ui/ ./verifier-ui/
RUN pip install --no-cache-dir --no-deps -e .

RUN mkdir -p /data
ENV PYTHONUNBUFFERED=1

EXPOSE 8080
ENTRYPOINT ["python3", "-m", "aegismesh.cli"]

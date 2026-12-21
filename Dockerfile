FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src

ENV PYTHONPATH=/app/src
ENV PYTHONUNBUFFERED=1

EXPOSE 8788
CMD ["python", "-m", "agent_gate", "serve", "--host", "0.0.0.0", "--port", "8788", "--db", "/data/agent_gate.sqlite"]

# Railway Dockerfile for hunt_bot
FROM python:3.12-slim

WORKDIR /app

# Install system deps (for lxml/cryptodome)
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc libxml2-dev libxslt-dev libffi-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY hunt_bot.py proxies.txt ./

# Railway sets PORT but we're a worker (no web server)
# Just run the bot
CMD ["python", "hunt_bot.py"]
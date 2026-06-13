# ============================================================
#  APISec Lab — Vulnerable SOAP Server
#  NE PAS UTILISER EN PRODUCTION
# ============================================================
FROM python:3.11-slim

LABEL maintainer="APISec PFE"
LABEL description="Intentionally vulnerable SOAP server for security testing"
LABEL warning="FOR SECURITY TESTING ONLY — DO NOT DEPLOY IN PRODUCTION"

# Dépendances système pour lxml (parser XML vulnérable)
RUN apt-get update && apt-get install -y --no-install-recommends \
        libxml2-dev \
        libxslt1-dev \
        gcc \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Dépendances Python
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Code source
COPY app.py .

# Port exposé
EXPOSE 8080

# Lancement
CMD ["python", "app.py"]

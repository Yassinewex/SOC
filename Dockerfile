FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN useradd --system --uid 10001 soc && mkdir -p instance/uploads && chown -R soc instance
USER soc

EXPOSE 5000
HEALTHCHECK --interval=15s --timeout=5s --retries=6 --start-period=20s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:5000/health')"

# "import run" prépare la base une seule fois : deux workers qui créent les tables en même temps font échouer le premier démarrage
CMD ["sh", "-c", "python -c 'import run' && exec gunicorn --bind 0.0.0.0:5000 --workers 2 --threads 4 --timeout 120 run:app"]

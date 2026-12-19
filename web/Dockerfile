FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Utilisateur non-root
RUN groupadd --system --gid 10001 app \
 && useradd --system --uid 10001 --gid app --create-home app

# INSTALL_DEV=1 ajoute requirements-dev.txt (tests, Faker). Défaut : image de production.
ARG INSTALL_DEV=0
COPY requirements.txt requirements-dev.txt ./
RUN pip install -r requirements.txt \
 && if [ "$INSTALL_DEV" = "1" ]; then pip install -r requirements-dev.txt; fi \
 && pip uninstall -y setuptools wheel

# Correctifs de sécurité Debian. APT_REFRESH change à chaque exécution du CI : sans cela, le cache GitHub Actions
# garderait cette étape figée et manquerait les correctifs publiés depuis (Trivy échouerait alors à tort).
ARG APT_REFRESH=local
RUN echo "Mises à jour Debian (${APT_REFRESH})" \
 && apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/*

COPY wsgi.py .
COPY app ./app

# Dossier d'upload (le volume nommé hérite de ces droits à sa création)
RUN mkdir -p /app/uploads && chown -R app:app /app

USER app
EXPOSE 8000

CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--access-logfile", "-", "wsgi:app"]

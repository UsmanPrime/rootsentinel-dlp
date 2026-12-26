ARG PYTHON_IMAGE
FROM ${PYTHON_IMAGE}
ARG SOURCE_COMMIT=unqualified
WORKDIR /opt/rootsentinel/backend
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 RS_ENTERPRISE_SOURCE_COMMIT=${SOURCE_COMMIT}
COPY backend/requirements.lock backend/requirements-identity.lock backend/requirements-distributed.lock backend/requirements-cloud.lock ./
RUN python -m pip install --no-cache-dir --only-binary=:all: --require-hashes -r requirements.lock -r requirements-identity.lock -r requirements-distributed.lock -r requirements-cloud.lock
COPY backend/app ./app
COPY backend/migrations ./migrations
COPY backend/alembic.ini ./alembic.ini
USER 65532:65532
ENTRYPOINT ["python", "-B", "-m", "app.enterprise_runtime"]

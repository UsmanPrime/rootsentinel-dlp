ARG ENTERPRISE_IMAGE
FROM ${ENTERPRISE_IMAGE}
ARG WHEEL
ARG WHEEL_SHA256
USER 0
COPY ${WHEEL} /opt/wheels/
RUN set -eu; wheel="/opt/wheels/$(basename "$WHEEL")"; \
    printf '%s  %s\n' "$WHEEL_SHA256" "$wheel" | sha256sum -c -; \
    python -m pip install --no-cache-dir --no-deps "$wheel"; \
    python -c 'from app.crypto.cdc_native import validate_backend; validate_backend("native")'; \
    rm "$wheel"
USER 65532:65532

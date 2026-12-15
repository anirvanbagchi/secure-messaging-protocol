FROM python:3.15.3-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
RUN groupadd --system --gid 10001 smp \
    && useradd --system --uid 10001 --gid smp --home-dir /home/smp --create-home --shell /usr/sbin/nologin smp \
    && mkdir -p /keys /keygen/alice /keygen/bob /logs /requests /leak \
    && chown smp:smp /keys /keygen/alice /keygen/bob /logs /requests /leak \
    && chmod 700 /keys /keygen/alice /keygen/bob \
    && chmod 755 /logs /requests /leak
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install . && rm -rf build src/*.egg-info

FROM base AS test
COPY requirements.txt ./
RUN pip install -r requirements.txt
COPY tests ./tests
RUN chown -R smp:smp /app
USER smp
CMD ["python", "-m", "pytest", "-p", "no:cacheprovider", "-o", "addopts=", "-rs", "tests"]

FROM base AS runtime
COPY --chmod=0755 docker/*.sh /app/docker/
USER smp
CMD ["smp", "--help"]

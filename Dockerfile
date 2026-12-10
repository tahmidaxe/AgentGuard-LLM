FROM python:3.12-slim-bookworm AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /opt/agentguard
COPY pyproject.toml ./
COPY src ./src

FROM base AS detector
RUN python -m pip install '.[models]'
USER 10001:10001
ENTRYPOINT ["agentguard"]

FROM base AS gateway
RUN python -m pip install .
USER 10001:10001
EXPOSE 8443
ENTRYPOINT ["agentguard"]

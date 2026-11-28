FROM ghcr.io/astral-sh/uv:python3.11-bookworm-slim

WORKDIR /app
COPY services/control-plane /app/services/control-plane
RUN uv sync --project services/control-plane --locked --no-dev \
    && groupadd --gid 10001 linklet \
    && useradd --uid 10001 --gid linklet --no-create-home linklet \
    && mkdir -p /var/lib/linklet-console \
    && chown linklet:linklet /var/lib/linklet-console \
    && chmod 700 /var/lib/linklet-console

ENV PATH="/app/services/control-plane/.venv/bin:$PATH" \
    LINKLET_ENV=production \
    LINKLET_STATE_DIR=/var/lib/linklet-console \
    LINKLET_HOST=0.0.0.0 \
    LINKLET_PORT=8080 \
    LINKLET_WORKER_HOST=0.0.0.0 \
    LINKLET_WORKER_PORT=8443

USER linklet
EXPOSE 8080 8443
ENTRYPOINT ["linklet-console"]
CMD ["serve"]

# One image for every lab component; the compose file picks the command.
FROM python:3.13-slim AS build
RUN pip install --no-cache-dir uv==0.13.13
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
# Dependencies first so code changes don't invalidate the layer.
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
RUN uv sync --frozen --no-dev

FROM python:3.13-slim
RUN useradd --create-home --uid 10001 lab
WORKDIR /app
COPY --from=build /app /app
COPY detections ./detections
COPY scenarios ./scenarios
ENV PATH="/app/.venv/bin:$PATH" PYTHONUNBUFFERED=1
USER lab
ENTRYPOINT ["lab"]
CMD ["--help"]

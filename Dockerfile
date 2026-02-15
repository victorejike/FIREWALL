FROM debian:bookworm-slim AS cpp-builder
RUN apt-get update && apt-get install -y --no-install-recommends g++ make && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY backend ./backend
RUN make -C backend all test

FROM python:3.12-slim
WORKDIR /app
COPY --from=cpp-builder /build/backend/bin/firewall_capture /app/backend/bin/firewall_capture
COPY config ./config
COPY middleware ./middleware
COPY cli ./cli
COPY sdk ./sdk
COPY frontend ./frontend
COPY scripts ./scripts
COPY pyproject.toml README.md ./

RUN mkdir -p /app/logs && pip install --no-cache-dir --no-deps -e .

ENV FIREWALL_HOST=0.0.0.0
ENV FIREWALL_PORT=8765
ENV FIREWALL_PROFILE=home-lab
EXPOSE 8765

CMD ["sh", "-c", "python3 -m middleware.api_server --host ${FIREWALL_HOST} --port ${FIREWALL_PORT} --profile ${FIREWALL_PROFILE} --db /app/logs/firewall.db"]

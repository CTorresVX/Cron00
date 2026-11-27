# syntax=docker/dockerfile:1

FROM dhi.io/rust:1-debian13-dev AS builder
WORKDIR /app

# Cachear dependencias primero
COPY Cargo.toml Cargo.lock* ./
RUN mkdir -p src && echo "fn main() {}" > src/main.rs \
    && cargo build --release \
    && rm -rf src

# Compilar el binario real
COPY src ./src
RUN touch src/main.rs && cargo build --release

FROM dhi.io/rust:1-debian13 AS runtime
WORKDIR /app
COPY --from=builder /app/target/release/wazuh-disconnected-reporter /usr/local/bin/wazuh-disconnected-reporter

# Las imágenes runtime DHI ejecutan como usuario no-root (UID 65532).
# El servidor MCP de Wazuh corre fuera de este contenedor; el agente se conecta a él por HTTP (MCP_URL).
ENTRYPOINT ["/usr/local/bin/wazuh-disconnected-reporter"]

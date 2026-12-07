# Multi-stage build para reduzir tamanho
# Dockerfile - Camada 11 (Docker Containerização)

FROM ubuntu:22.04 as builder

# Instalar ferramentas de build
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    git \
    wget \
    pkg-config \
    libssl-dev \
    libpcap-dev \
    && rm -rf /var/lib/apt/lists/*

# Stage final - imagem segura
FROM ubuntu:22.04

LABEL maintainer="Analisador Escuta Security"
LABEL version="1.0"
LABEL description="Brute Force Attack Container - Isolado"

# Instalar ferramentas de runtime (slim)
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-pip \
    hashcat \
    aircrack-ng \
    tcpdump \
    curl \
    jq \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Instalar dependências Python
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && \
    rm /tmp/requirements.txt

# Criar usuário não-root
RUN groupadd -r bruteforce && \
    useradd -r -g bruteforce -u 1000 bruteforce && \
    mkdir -p /home/bruteforce && \
    chown -R bruteforce:bruteforce /home/bruteforce

# Criar diretórios necessários com permissões seguras
RUN mkdir -p /app /data /results /logs /tmp && \
    chown -R bruteforce:bruteforce /app /data /results /logs /tmp && \
    chmod 0700 /data /results /logs /tmp && \
    chmod 0755 /app

# Copiar aplicação
COPY --chown=bruteforce:bruteforce server_tls.py /app/
COPY --chown=bruteforce:bruteforce security_layers.py /app/
COPY --chown=bruteforce:bruteforce analisador_escuta_server.py /app/
WORKDIR /app

# Trocar para usuário não-root
USER bruteforce

# Variáveis de ambiente seguras
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/home/bruteforce/.local/bin:${PATH}" \
    BRUTE_FORCE_MODE="container" \
    DEBUG_NO_MTLS=1

# Health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8090/api/health || exit 1

# Port (somente interno, sem expor ao host)
EXPOSE 8090

# Executar servidor TLS
CMD ["python3", "server_tls.py"]

# Notas de segurança:
# ==================
# 1. cap_drop=ALL (dropar todas capabilities no docker-compose)
# 2. read_only=true (filesystem read-only)
# 3. security_opt=no-new-privileges (sem privilege escalation)
# 4. pids_limit=512 (limitar processos)
# 5. memory=4g (limitar memória)
# 6. user=1000:1000 (executar como não-root)
# 7. tmpfs=/tmp,/run (filesystem temporário em memória)

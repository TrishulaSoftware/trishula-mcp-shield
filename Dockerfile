# Trishula MCP Shield - Sovereign Container Image
FROM python:3.12-slim-bookworm

LABEL org.opencontainers.image.title="Trishula MCP Shield" \
      org.opencontainers.image.description="MCP Protocol Security Scanner & Runtime WAF. Zero dependencies." \
      org.opencontainers.image.url="https://trishulasoftware.github.io" \
      org.opencontainers.image.source="https://github.com/TrishulaSoftware/trishula-mcp-shield" \
      org.opencontainers.image.vendor="Trishula Software" \
      org.opencontainers.image.authors="Cliff Finneyfrock" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app

RUN groupadd -r shield && useradd -r -g shield shield

COPY mcp_shield.py mcp_server.py pyproject.toml README.md LICENSE SKILL.md ./

RUN python -m py_compile mcp_shield.py mcp_server.py && \
    pip install --no-cache-dir . && \
    chown -R shield:shield /app

USER shield

ENTRYPOINT ["mcp-shield"]
CMD ["--help"]

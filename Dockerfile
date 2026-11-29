# SecureMCPGateway: the gateway as an HTTP MCP endpoint over the demo workspace.
#   docker build -t securemcp .
#   docker run --rm -p 8000:8000 securemcp
FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir ".[server]" && rm -rf /root/.cache \
 && useradd --create-home --uid 1000 app
USER app
EXPOSE 8000
ENTRYPOINT ["securemcp"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]

FROM alpine:3.21

WORKDIR /app
COPY --chmod=755 codex-tools /app/codex-tools
RUN touch /.komari-agent-container
ENTRYPOINT ["/app/codex-tools"]
CMD ["--help"]

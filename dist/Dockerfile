# Optional container image. edge does not need Docker; this is a convenience.
# Build from release artifacts:  docker build -f dist/Dockerfile --build-arg ARCH=x86_64 -t edge dist/out
FROM scratch
ARG ARCH=x86_64
COPY edge-${ARCH}-linux /edge
# Config at /etc/edge/edge.toml, state (certificates, ACME account) at /var/lib/edge: mount both as volumes.
VOLUME ["/etc/edge", "/var/lib/edge"]
EXPOSE 80 443
ENTRYPOINT ["/edge"]
CMD ["run", "--config", "/etc/edge/edge.toml"]

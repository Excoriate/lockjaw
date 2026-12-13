FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

LABEL org.opencontainers.image.source="https://github.com/Excoriate/lockjaw" \
      org.opencontainers.image.licenses="MIT"

# Release packaging extracts the executable from the verified Linux archive.
ARG TARGETARCH
COPY --chmod=0555 dist/linux/${TARGETARCH}/lockjaw /lockjaw
USER 65532:65532
WORKDIR /work
ENTRYPOINT ["/lockjaw"]

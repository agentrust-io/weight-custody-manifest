# Only the already-built static reader and public test corpus enter this image.
FROM scratch
COPY --chmod=0555 reader /reader
COPY --chmod=0444 hybrid-seal-v1.json /corpus.json
USER 65534:65534
ENTRYPOINT ["/reader", "/corpus.json"]

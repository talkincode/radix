FROM scratch
COPY radix-server /usr/local/bin/radix-server
WORKDIR /var/lib/radix
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/radix-server"]
CMD ["--config", "/etc/radix/radix.toml"]

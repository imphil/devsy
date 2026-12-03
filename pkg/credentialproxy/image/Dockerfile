# Devsy credential proxy: one image for the holder, the Envoy proxy and the
# redirect container of a workspace (see pkg/credentialproxy).
FROM envoyproxy/envoy:v1.39.6

USER root
RUN apt-get update \
 && apt-get install -y --no-install-recommends iptables \
 && rm -rf /var/lib/apt/lists/*

COPY swap.lua /etc/credential-proxy/swap.lua
COPY entrypoint.sh /usr/local/bin/credential-proxy
RUN chmod 0755 /usr/local/bin/credential-proxy && chmod 0644 /etc/credential-proxy/swap.lua

ENTRYPOINT ["/usr/local/bin/credential-proxy"]
CMD ["holder"]

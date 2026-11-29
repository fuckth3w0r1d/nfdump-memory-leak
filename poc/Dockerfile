FROM debian:sid

RUN apt-get update \
 && apt-get install -y --no-install-recommends nfdump=1.7.10-1 python3-minimal \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /data

RUN dpkg-query -W nfdump

EXPOSE 9995/udp
CMD ["nfcapd", "-p", "9995", "-w", "/data"]

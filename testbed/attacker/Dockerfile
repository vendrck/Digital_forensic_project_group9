# Attacker toolbox for the staged smart-home incident (lab only).
# Idle by default; scripts/incident.sh execs the attack steps inside this container.
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap \
        mosquitto-clients \
        tcpdump \
        iproute2 \
        iputils-ping \
        python3 \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /loot
CMD ["sleep", "infinity"]

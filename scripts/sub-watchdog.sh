#!/bin/bash
if ! curl -fsLm 5 "http://127.0.0.1:25500/version" >/dev/null; then
    logger -t sub-watchdog "Subconverter unresponsive! Restarting..."
    cd /root/sub-manager && docker compose restart subconverter
fi
if ! curl -fsLm 5 "http://127.0.0.1:3001" >/dev/null; then
    logger -t sub-watchdog "Sub-Store unresponsive! Restarting..."
    cd /root/sub-manager && docker compose restart sub-store
fi
if ! curl -fskLm 5 "https://127.0.0.1:8443/healthz" >/dev/null; then
    logger -t sub-watchdog "Nginx unresponsive! Restarting..."
    docker restart sub-store-ssl
fi

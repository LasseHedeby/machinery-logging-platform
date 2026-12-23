# OPC UA Collector (Optional Profile)

Optional industrial collector bridging OPC UA servers (Siemens S7-1500, Beckhoff TwinCAT, B&R, Rockwell, etc.) to the Machinery Logging Platform with local WAL store-and-forward.

Enable with Docker Compose profile `opcua`:

```bash
COMPOSE_PROFILES=demo,opcua docker compose --env-file .env up -d --build
```

Configure `OPCUA_ENDPOINT`, `OPCUA_MACHINE_ID`, `OPCUA_MACHINE_TOKEN`, and `OPCUA_NODES` in `deploy/.env`.

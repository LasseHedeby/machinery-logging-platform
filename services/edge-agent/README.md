# MLP Edge Store-and-Forward Agent

Lightweight, zero-dependency Python agent designed to run directly on an industrial IPC or Linux PLC gateway.

- Accepts JSON event envelopes over local UDP (`127.0.0.1:5514`)
- Persists events to a durable disk WAL spool (`--spool-dir`) when the plant network is disconnected
- Reliably forwards events over HTTPS to `POST https://<platform>/api/push` using a per-machine `X-Machine-Token` generated in **Console → Machines**

Example usage:

```bash
python3 agent.py \
  --push-url https://mlp.plant.example.com/api/push \
  --token mlpm_... \
  --machine-id press-02 \
  --ca-file /etc/mlp/ca.pem
```

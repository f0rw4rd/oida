FROM python:3.12-slim

COPY mock/mc_plc.py /app/mc_plc.py

HEALTHCHECK --interval=5s --timeout=3s --retries=12 --start-period=3s \
  CMD python3 -c "import socket; s=socket.create_connection(('127.0.0.1', 5007), timeout=2); s.close()" || exit 1

CMD ["python3", "/app/mc_plc.py"]

FROM python:3.12-slim

WORKDIR /app
COPY internal_metrics_socket.py /app/internal_metrics_socket.py

RUN useradd --create-home --shell /usr/sbin/nologin telemetry
USER telemetry

EXPOSE 9100
CMD ["python3", "/app/internal_metrics_socket.py"]

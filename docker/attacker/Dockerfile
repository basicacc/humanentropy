FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1
RUN pip install scapy requests websockets dnspython
# scapy needs libpcap for ICMP raw sockets
RUN apt-get update && apt-get install -y libpcap-dev && rm -rf /var/lib/apt/lists/*
COPY run_channels.sh /app/run_channels.sh
RUN chmod +x /app/run_channels.sh
WORKDIR /app
CMD ["/app/run_channels.sh"]

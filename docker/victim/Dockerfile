FROM python:3.12-slim
RUN pip install flask websockets asyncio
COPY victim_servers.py /app/victim_servers.py
WORKDIR /app
CMD ["python", "victim_servers.py"]

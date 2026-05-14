FROM python:3.12-slim
RUN pip install requests websockets
COPY run_benign.py /app/run_benign.py
WORKDIR /app
CMD ["python", "/app/run_benign.py"]

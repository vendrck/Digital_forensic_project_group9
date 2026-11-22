FROM python:3.12-slim
RUN pip install --no-cache-dir paho-mqtt==2.1.0
WORKDIR /app
COPY door_lock.py .
ENV PYTHONUNBUFFERED=1
CMD ["python", "door_lock.py"]

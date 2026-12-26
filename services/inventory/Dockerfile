FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY api.py authorize.py store.py xfcc.py ./
USER 1000
# Chỉ nghe 127.0.0.1: app tin header XFCC, nên chỉ Envoy cùng pod được gọi vào
CMD ["uvicorn", "api:app", "--host", "127.0.0.1", "--port", "8080", "--no-access-log"]

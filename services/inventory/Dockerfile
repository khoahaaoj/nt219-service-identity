FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY api.py authorize.py store.py xfcc.py ./
USER 1000
# Listen on 127.0.0.1 only: the app trusts the XFCC header, so only Envoy in the same pod may call it
CMD ["uvicorn", "api:app", "--host", "127.0.0.1", "--port", "8080", "--no-access-log"]

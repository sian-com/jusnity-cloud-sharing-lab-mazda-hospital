FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

RUN useradd --system --uid 10115 --no-create-home lab_vault_app
COPY main.py .

USER 10115
EXPOSE 8000
# api のポートはホストに公開せず、gateway（nginx）からだけ届く。X-Forwarded-For は gateway が接続元で上書きする
# （gateway/nginx.conf）ので、ここで受け取る値は要求側が偽装できない
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*"]

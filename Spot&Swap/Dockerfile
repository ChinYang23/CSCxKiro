# Optional: run Spot&Swap in Docker
#   docker build -t spot-and-swap .
#   docker run -p 8000:8000 spot-and-swap      ->  http://127.0.0.1:8000
FROM python:3.12-slim
WORKDIR /app
COPY api/requirements.txt api/requirements.txt
RUN pip install --no-cache-dir -r api/requirements.txt
COPY api api
COPY web web
WORKDIR /app/api
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]

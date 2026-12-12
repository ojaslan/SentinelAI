FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv/sentinelai
RUN useradd --create-home --uid 10001 sentinel
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY frontend ./frontend
COPY scripts ./scripts
COPY sample_manifests ./sample_manifests
RUN mkdir -p data && chown -R sentinel:sentinel /srv/sentinelai
USER sentinel
EXPOSE 8000 8501
# Default: API. Override the command for the worker or dashboard:
#   python scripts/run_worker.py
#   streamlit run frontend/streamlit_app.py --server.address 0.0.0.0
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

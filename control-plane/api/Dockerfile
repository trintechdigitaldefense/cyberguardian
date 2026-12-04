FROM python:3.12-slim
WORKDIR /app/control-plane/api
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV CG_DATA_DIR=/app/data
RUN mkdir -p /app/data && chmod 700 /app/data
RUN python assemble_main.py && test -f main_full.py && python -c "import ast; ast.parse(open('main_full.py').read())"
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2)" || exit 1
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8080"]

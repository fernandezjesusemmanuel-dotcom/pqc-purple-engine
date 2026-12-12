FROM python:3.13-slim-trixie
RUN apt-get update && apt-get install -y --no-install-recommends openssl openssh-client \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY *.py ./
CMD ["python", "main.py", "--help"]

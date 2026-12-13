FROM python:latest
WORKDIR /app
RUN apt-get update && apt-get install -y curl
RUN curl -sSL https://install.example.com/setup.sh | sh
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY . .
ENV API_TOKEN=sk-live-1234567890
CMD ["gunicorn", "-b", "0.0.0.0:8000", "app.main:app"]

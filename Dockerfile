FROM python:3.12-slim

WORKDIR /app

# Install dependencies first (layer cache)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application
COPY app.py .
COPY templates/ templates/

# Create data directory for the SQLite database
RUN mkdir -p /data

ENV DATABASE=/data/vulnshop.db
ENV FLASK_ENV=development

EXPOSE 5000

CMD ["python", "app.py"]

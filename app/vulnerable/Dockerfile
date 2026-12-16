FROM python:3.9-buster

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .

EXPOSE 5001
# FAIBLESSE VOLONTAIRE : exécution en root, pas de HEALTHCHECK
CMD ["python", "app.py"]

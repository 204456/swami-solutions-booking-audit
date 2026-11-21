FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN pip install --no-cache-dir cryptography==50.0.0
COPY server.py accounts.py mfa.py audit.py index.html audit.html request.html style.css swami-brand.png ./
CMD ["python","server.py"]

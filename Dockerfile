FROM python:3.11-alpine

WORKDIR /app

# Instalar dependencias del sistema para pywinrm y ldap3
RUN apk add --no-cache gcc musl-dev linux-headers libffi-dev openssl-dev

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

ENTRYPOINT ["python", "-m", "src.main"]

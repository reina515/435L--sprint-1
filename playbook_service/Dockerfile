# Security Playbook and Response Automation Service (port 5009) - same Dockerfile as Lab 8
# Build from the PROJECT ROOT, because the service also needs shared/ and database/schema.sql:
#   docker build -f playbook_service/Dockerfile -t playbook-service .
# Secrets are not copied into the image (see Dockerfile.dockerignore); they come from .env at run time.

# start by pulling the python image (3.12, because Flask 3.1 needs Python 3.9+)
FROM python:3.12-alpine

# copy the requirements file into the image
COPY ./requirements.txt /app/requirements.txt

# switch working directory
WORKDIR /app

# install the dependencies and packages in the requirements file
RUN pip install -r requirements.txt

# copy every content from the local file to the image
COPY . /app

CMD ["python3", "playbook_service/app.py"]

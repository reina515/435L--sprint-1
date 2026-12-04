# Mock threat-intelligence feed (port 5010) - same Dockerfile as the services
# Build from the PROJECT ROOT, like the services:
#   docker build -f mock_threat_feed/Dockerfile -t threat-feed .
# It only holds made-up data and needs no secrets.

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

CMD ["python3", "mock_threat_feed/app.py"]

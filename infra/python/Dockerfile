FROM python:3.12-slim
RUN python -m pip install --no-cache-dir pip==26.3 packaging==26.0
COPY resolve.py /opt/smartsca/resolve.py
USER 1000:1000
WORKDIR /tmp
ENTRYPOINT ["python", "-I", "/opt/smartsca/resolve.py"]

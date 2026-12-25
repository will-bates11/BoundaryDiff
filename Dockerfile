FROM python:3.12-slim

WORKDIR /app

COPY . .

# Runtime dependencies only; the dev extra is for contributors.
RUN pip install --no-cache-dir .

ENTRYPOINT ["boundarydiff"]
CMD ["--help"]

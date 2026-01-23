FROM python:3.11-slim

# Set working directory
WORKDIR /app

# Copy requirements first for better caching
COPY connector/requirements.txt /app/connector/requirements.txt

# Install Python dependencies
RUN pip install --no-cache-dir -r connector/requirements.txt

# Copy connector code
COPY connector/ /app/connector/

# Copy scripts
COPY scripts/ /app/scripts/

# Make entrypoint script executable
RUN chmod +x /app/scripts/entrypoint.sh

# Set Python path
ENV PYTHONPATH=/app
ENV PYTHONUNBUFFERED=1

# Set entrypoint
ENTRYPOINT ["/app/scripts/entrypoint.sh"]

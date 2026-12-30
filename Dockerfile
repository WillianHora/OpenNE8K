FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY huawei_sim ./huawei_sim
COPY config.json .

# SSH, Telnet, CoA/DM, SNMP e BGP (NetFlow só sai do container, para o coletor)
EXPOSE 2222 2323 3799/udp 1161/udp 179

# Estado (sim_state.json, sessões, chave SSH) fica em /data para sobreviver à recriação do container
ENV PYTHONPATH=/app
WORKDIR /data
VOLUME ["/data"]
CMD ["python", "-m", "huawei_sim", "--config", "/app/config.json"]

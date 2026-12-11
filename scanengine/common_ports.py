"""Common service ports beyond nmap's top 1000 (FIX 1, Swayam 30 Nov; UNKNOWN-ENV-30N).

nmap's top-1000 list is ranked by how often a port was open in nmap's own internet-wide survey
(nmap-services' frequency column). Services that run inside networks rather than on the internet rank
low there, so the top 1000 misses them: SIEM and log agents, search and data clusters, container
orchestration, management consoles and remote-access/sync services, AI and model servers. A profile with `common_ports: true`
(`standard`) lists these ports in the ports stage's first extra call, beside its own `extra_ports`
and the auto-fragile signature ports (autofragile.extra_ports).

What this list is and is not:
- General: every entry is a product's documented default port, named in `source`. None was picked
  because one network had it open. A port seen open on one network and documented by no product
  (8890, run 20261130_120518) is not listed.
- A port list only. It adds TCP listing probes (naabu SYN or connect, then one nmap connect to
  confirm an open one). It adds no version, web or TLS probe. Whether a later stage may touch an
  open port is still decided by the fragile rules, unchanged.
- Never on a site-fragile host: the site-fragile hosts' own extra call (autofragile.own_extra_ports)
  keeps only the profile's and the site's ports. An address the auto-fragile signatures flag is
  flagged after the listing, from what it answered, so it was listed like any other live host.
- Not with a broken ruleset (autofragile.extra_ports_or_why): then one call covers every live
  address, the site-fragile ones too, so only today's list goes out.
- TCP only. The ports stage lists TCP. Syslog's 514/udp needs a UDP pass, which the engine does
  not have. 514/tcp is in the top 1000 already.

`nmap_freq` is the port's TCP frequency in nmap-services (nmap 7.99x), 0.0 when nmap does not
list it. Every entry is at or below the frequency of the 1000th port, so none is already listed
by the top-1000 call (a tie may be; that costs one repeated probe, never a missed one).
"""
from __future__ import annotations

from dataclasses import dataclass

GROUPS = ("siem", "data", "containers", "management", "ai")
GROUP_WORDS = {"siem": "SIEM and log agents and their APIs", "data": "search and data clusters",
               "containers": "container and orchestration services", "management": "management consoles and remote-access/sync services",
               "ai": "AI and model servers"}
MAX = 48                    # one extra call: about 4.6% more ports per host than the top 1000


@dataclass(frozen=True)
class CommonPort:
    port: int
    group: str
    service: str
    source: str
    nmap_freq: float
    proto: str = "tcp"


COMMON_PORTS: tuple[CommonPort, ...] = (
    # SIEM and log agents, and their APIs
    CommonPort(1514, "siem", "Wazuh agent events", "Wazuh docs, architecture: required ports (1514/tcp agent connection)", 0.0),
    CommonPort(1515, "siem", "Wazuh agent enrollment", "Wazuh docs, architecture: required ports (1515/tcp enrollment)", 0.000038),
    CommonPort(55000, "siem", "Wazuh server API", "Wazuh docs, architecture: required ports (55000/tcp server RESTful API)", 0.000076),
    # 5044 (Logstash Beats input) is left out: it is also the LXI lab-instrument event port, which no signature protects,
    # and on an unknown network the safer side wins (FIX 1 review NIT-5)
    CommonPort(8220, "siem", "Elastic Fleet Server", "Elastic docs, Deploy on-premises Fleet Server: default port "
               "assignments (Elastic Agent -> Fleet Server 8220)", 0.0),
    CommonPort(9997, "siem", "Splunk forwarder receiving port", "Splunk docs, Forwarding Data: configure a receiver (9997 by convention)", 0.0),
    CommonPort(6514, "siem", "syslog over TLS", "IETF RFC 5425 (TLS transport mapping for syslog): port 6514", 0.0),
    CommonPort(24224, "siem", "Fluentd / Fluent Bit forward input", "Fluentd docs, in_forward plugin: default port 24224", 0.0),
    CommonPort(4317, "siem", "OpenTelemetry collector, OTLP gRPC", "OpenTelemetry docs, OTLP specification: default gRPC port 4317", 0.0),
    CommonPort(4318, "siem", "OpenTelemetry collector, OTLP HTTP", "OpenTelemetry docs, OTLP specification: default HTTP port 4318", 0.0),
    CommonPort(3100, "siem", "Grafana Loki HTTP API", "Grafana Loki docs, configuration: server http_listen_port default 3100", 0.0),
    # search and data clusters
    CommonPort(9300, "data", "Elasticsearch / OpenSearch transport", "Elastic docs, networking settings: transport.port default 9300-9400", 0.000076),
    CommonPort(5601, "data", "Kibana / OpenSearch Dashboards", "Elastic docs, Kibana settings: server.port default 5601", 0.0),
    CommonPort(27017, "data", "MongoDB", "MongoDB docs, default MongoDB port: 27017", 0.000076),
    CommonPort(6379, "data", "Redis", "Redis docs, redis.conf: port 6379", 0.000076),
    CommonPort(11211, "data", "Memcached", "Memcached docs / man page: -p default 11211", 0.0),
    CommonPort(5984, "data", "CouchDB HTTP API", "Apache CouchDB docs, configuring CouchDB: [chttpd] port 5984", 0.0),
    CommonPort(9042, "data", "Cassandra / ScyllaDB CQL", "Apache Cassandra docs, cassandra.yaml: native_transport_port 9042", 0.0),
    CommonPort(2181, "data", "Apache ZooKeeper client port", "Apache ZooKeeper docs, admin guide: clientPort 2181", 0.0),
    CommonPort(9092, "data", "Apache Kafka broker", "Apache Kafka docs, quickstart / broker listeners: 9092", 0.0),
    CommonPort(7474, "data", "Neo4j HTTP", "Neo4j docs, ports: HTTP 7474", 0.0),
    CommonPort(7687, "data", "Neo4j Bolt", "Neo4j docs, ports: Bolt 7687", 0.0),
    CommonPort(5672, "data", "RabbitMQ / AMQP 0-9-1", "RabbitMQ docs, networking: port access (5672 AMQP)", 0.000076),
    CommonPort(15672, "data", "RabbitMQ management UI and API", "RabbitMQ docs, networking: port access (15672 management plugin)", 0.0),
    CommonPort(33060, "data", "MySQL X Protocol (X Plugin)", "MySQL 8.0 Reference Manual, X Plugin options and variables: "
               "mysqlx_port default 33060", 0.0),
    # container and orchestration services
    CommonPort(2375, "containers", "Docker Engine API, plain", "Docker docs, dockerd: daemon socket option (2375 unencrypted)", 0.000076),
    CommonPort(2376, "containers", "Docker Engine API, TLS", "Docker docs, protect the Docker daemon socket (2376 TLS)", 0.000076),
    CommonPort(2379, "containers", "etcd client API", "etcd docs, configuration: listen-client-urls default 2379", 0.0),
    CommonPort(2380, "containers", "etcd peer", "etcd docs, configuration: listen-peer-urls default 2380", 0.0),
    CommonPort(6443, "containers", "Kubernetes API server", "Kubernetes docs, ports and protocols: control plane 6443", 0.0),
    CommonPort(10250, "containers", "Kubernetes kubelet API", "Kubernetes docs, ports and protocols: kubelet API 10250", 0.0),
    CommonPort(10255, "containers", "Kubernetes kubelet read-only port", "Kubernetes docs, kubelet reference: --read-only-port 10255 (older defaults)", 0.000076),
    CommonPort(4646, "containers", "HashiCorp Nomad HTTP API", "HashiCorp Nomad docs, agent configuration: ports.http default 4646", 0.0),
    # management consoles and remote-access/sync services (item 340: KDE Connect, Delivery Optimization, ZeroTier)
    CommonPort(8834, "management", "Tenable Nessus web UI", "Tenable docs, Nessus port requirements: 8834/tcp", 0.0),
    CommonPort(9443, "management", "Portainer HTTPS UI (also WSO2 and other admin consoles)", "Portainer docs, install: HTTPS port 9443", 0.000152),
    CommonPort(9440, "management", "Nutanix Prism", "Nutanix docs, ports and protocols: Prism 9440/tcp", 0.0),
    CommonPort(7180, "management", "Cloudera Manager admin console", "Cloudera docs, ports used by Cloudera Manager: 7180", 0.0),
    CommonPort(1716, "management", "KDE Connect", "KDE Connect wiki (userbase): KDE Connect uses TCP and UDP 1714-1764 "
               "(1716 is in that range; that it is the one listened on is our recollection)", 0.0),
    CommonPort(7680, "management", "Windows Delivery Optimization peer port", "Microsoft Learn, Delivery Optimization: "
               "TCP 7680 for peer-to-peer connections", 0.0),
    CommonPort(9993, "management", "ZeroTier One service", "ZeroTier docs: default port 9993 (UDP peer traffic; on TCP 9993 the "
               "ZeroTier service's local control port)", 0.0),
    # 5040 (Windows Connected Devices Platform, CDPSvc) is left out: no product document names it as its default (item 340;
    # likely-roles.yml's pc-maker reads it as judgement), as 8890 above
    # AI and model servers (the profile's own extra_ports list Ollama, Gradio, ComfyUI, MCP Inspector, Qdrant)
    CommonPort(8501, "ai", "Streamlit app server", "Streamlit docs, configuration: server.port default 8501", 0.0),
    CommonPort(19530, "ai", "Milvus vector database", "Milvus docs, configure Milvus: proxy port 19530", 0.0),
    CommonPort(8265, "ai", "Ray dashboard and job API", "Ray docs, Ray dashboard: default port 8265", 0.0),
)


def ports() -> list[int]:
    """Every listed port once, in the order above."""
    return list(dict.fromkeys(e.port for e in COMMON_PORTS))

# kafka-spiffe

Kafka broker plugins that let clients authenticate with a SPIFFE x509-SVID, and let Kafka ACLs name the exact workload.

| Class | What it does |
|---|---|
| `SpiffeSslEngineFactory` | Takes the broker certificate and the trust bundle from the Workload API. Both rotate without a restart. Requires a client certificate. Accepts any SPIFFE ID the agent has a bundle for. |
| `SpiffeKafkaPrincipalBuilder` | Turns the client's SPIFFE ID into the Kafka user, `User:spiffe://<trust domain>/<path>`. |

The factory only checks that the certificate is real. Who may do what is decided by Kafka ACLs on the principal.

## Principal rules

| Client certificate | Kafka user |
|---|---|
| One valid `spiffe://` URI SAN | `User:<spiffe id>` |
| No `spiffe://` URI SAN | Kafka's default (the subject DN). Strimzi's own certificates need this. |
| More than one `spiffe://` URI SAN, or an invalid one | The connection is rejected. |

## Use with Strimzi

Build the image (see below), set it on the cluster, and configure one listener.

```yaml
spec:
  kafka:
    image: ghcr.io/defakto-security/kafka-spiffe:<tag>
    config:
      principal.builder.class: security.defakto.kafka.spiffe.SpiffeKafkaPrincipalBuilder
      # Strimzi names a listener <name in upper case>-<port>.
      spiffe.principal.listeners: SPIFFE-9093
    authorization:
      type: simple
    listeners:
      - name: spiffe
        port: 9093
        type: internal
        tls: true
        authentication:
          type: custom
          sasl: false
          listenerConfig:
            ssl.engine.factory.class: security.defakto.kafka.spiffe.SpiffeSslEngineFactory
    template:
      pod:
        volumes:
          - name: spirl-agent-socket
            csi:
              driver: csi.spiffe.io
              readOnly: true
      kafkaContainer:
        env:
          - name: SPIFFE_ENDPOINT_SOCKET
            value: unix:///mnt/spirl-agent-socket/agent.sock
        volumeMounts:
          - name: spirl-agent-socket
            mountPath: /mnt/spirl-agent-socket
```

Then grant access by exact SPIFFE ID, for example `kafka-acls.sh --bootstrap-server <broker:port> --add --allow-principal 'User:spiffe://corp.defakto.security/ns/argo/sa/sensor' --operation Read --topic events`.

The factory always requires a client certificate, so `ssl.client.auth` is not needed.

The broker certificate has a SPIFFE ID and no DNS name. A client must check the broker by SPIFFE ID, not by host name.

## Limits

- Strimzi allows a custom principal builder only when no listener uses OAuth.
- Kerberos (GSSAPI) listeners are not supported with this principal builder. It refuses them with a clear error.
- The broker does not connect out on the SPIFFE listener unless `ssl.spiffe.server.ids` names the broker IDs it may trust. Strimzi's own inter-broker traffic uses other listeners.
- A changed setting needs a broker restart. Kafka does not pass these keys to a running factory.
- Kafka checks a certificate at the handshake only. A client that loses its SVID keeps its open connection until it ends.
- Not yet run against a real Workload API agent or a Strimzi cluster. The tests run real TLS handshakes with a fake agent.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `spiffe.principal.listeners` | none | Comma-separated listener names that read a SPIFFE ID. Required. With none, nobody gets a SPIFFE principal. |
| `SPIFFE_ENDPOINT_SOCKET` (environment) | none | Workload API address. The way to set it. |
| `ssl.spiffe.socket.path` | `SPIFFE_ENDPOINT_SOCKET` | Same, as a listener setting. Kafka hands every listener's settings to every factory, so two listeners with different values are refused. |
| `ssl.spiffe.server.ids` | none | Comma-separated SPIFFE IDs of brokers this broker may connect to on the listener. With none, it does not connect out. SPIFFE listeners share this setting. A plain `ssl.spiffe.server.ids` wins over any listener-prefixed value, even when those differ or are missing. Without a plain value, a listener that leaves it out inherits the IDs set on another listener, and different prefixed values make the factory fail to start. "None" means it is unset in the plain form and on every SPIFFE listener. |
| `ssl.spiffe.init.timeout.ms` | `60000` | How long the broker waits for its first certificate before it fails to start |
| `ssl.principal.mapping.rules` | `DEFAULT` | Used only for certificates without a SPIFFE ID |

Only the listeners in `spiffe.principal.listeners` read a SPIFFE ID, because only they check the certificate against the SPIFFE bundle. A certificate from any other CA can carry any URI SAN.

## Build

```bash
mvn -B verify
docker build -t kafka-spiffe .
```

Pushing a `v*` tag builds and pushes `ghcr.io/defakto-security/kafka-spiffe:<tag>` for amd64 and arm64. Pin the tag in your deployment, or better the digest the workflow prints. Never move a tag.

`kafka.version` in `pom.xml` is the Kafka the plugins compile against. Keep it equal to the Kafka in the base image (`STRIMZI_KAFKA_IMAGE` in the `Dockerfile`).

## License

Apache-2.0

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
| More than one `spiffe://` URI SAN, or an invalid one | `User:ANONYMOUS`. No ACL names it, so it is denied. |

## Use with Strimzi

Build the image (see below), set it on the cluster, and configure one listener.

```yaml
spec:
  kafka:
    image: ghcr.io/defakto-security/kafka-spiffe:<tag>
    config:
      principal.builder.class: security.defakto.kafka.spiffe.SpiffeKafkaPrincipalBuilder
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
            ssl.client.auth: required
            ssl.engine.factory.class: security.defakto.kafka.spiffe.SpiffeSslEngineFactory
            ssl.spiffe.socket.path: unix:///spirl-agent-socket/agent.sock
    template:
      pod:
        volumes:
          - name: spirl-agent-socket
            csi:
              driver: csi.spiffe.io
              readOnly: true
      kafkaContainer:
        volumeMounts:
          - name: spirl-agent-socket
            mountPath: /spirl-agent-socket
```

Then grant access by exact SPIFFE ID, for example `kafka-acls.sh --add --allow-principal 'User:spiffe://corp.defakto.security/ns/argo/sa/sensor' --operation Read --topic events`.

The broker certificate has a SPIFFE ID and no DNS name. A client must check the broker by SPIFFE ID, not by host name.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `ssl.spiffe.socket.path` | `SPIFFE_ENDPOINT_SOCKET` | Workload API address |
| `ssl.principal.mapping.rules` | `DEFAULT` | Used only for certificates without a SPIFFE ID |

## Build

```bash
mvn -B verify
docker build -t kafka-spiffe .
```

Pushing a `v*` tag builds and pushes `ghcr.io/defakto-security/kafka-spiffe:<tag>` for amd64 and arm64. Pin the tag in your deployment. Never move a tag.

`kafka.version` in `pom.xml` is the Kafka the plugins compile against. Keep it equal to the Kafka in the base image (`STRIMZI_KAFKA_IMAGE` in the `Dockerfile`).

## License

Apache-2.0

package security.defakto.kafka.spiffe;

import io.spiffe.provider.SpiffeSslContextFactory;
import io.spiffe.workloadapi.DefaultX509Source;
import io.spiffe.workloadapi.X509Source;
import java.io.IOException;
import java.security.KeyStore;
import java.util.Collections;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import org.apache.kafka.common.config.SslConfigs;
import org.apache.kafka.common.security.auth.SslEngineFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Builds TLS engines from the SPIFFE Workload API, so the broker's certificate and its trust
 * bundle rotate without a restart.
 *
 * <p>This class only answers "is the certificate real". It accepts any SPIFFE ID whose bundle
 * the agent holds, in any trust domain. Who may do what is the ACLs' job, by the SPIFFE ID that
 * {@link SpiffeKafkaPrincipalBuilder} produces.
 *
 * <p>Set it on the listener, for example
 * {@code listener.name.<name>.ssl.engine.factory.class}. The server side always requires a
 * client certificate.
 *
 * <p>{@code ssl.spiffe.socket.path} sets the Workload API address, for example
 * {@code unix:///spirl-agent-socket/agent.sock}. When unset, the {@code SPIFFE_ENDPOINT_SOCKET}
 * environment variable is used.
 */
public final class SpiffeSslEngineFactory implements SslEngineFactory {

  static final String SOCKET_PATH_CONFIG = "ssl.spiffe.socket.path";

  private static final Logger log = LoggerFactory.getLogger(SpiffeSslEngineFactory.class);

  private String socketPath;
  private X509Source source;
  private SSLContext sslContext;
  private String[] protocols;
  private String[] cipherSuites;

  @Override
  public void configure(Map<String, ?> configs) {
    socketPath = stringOrNull(configs.get(SOCKET_PATH_CONFIG));
    protocols = splitOrNull(configs.get(SslConfigs.SSL_ENABLED_PROTOCOLS_CONFIG));
    cipherSuites = splitOrNull(configs.get(SslConfigs.SSL_CIPHER_SUITES_CONFIG));
    try {
      source =
          socketPath == null
              ? DefaultX509Source.newSource()
              : DefaultX509Source.newSource(
                  DefaultX509Source.X509SourceOptions.builder().spiffeSocketPath(socketPath).build());
      sslContext =
          SpiffeSslContextFactory.getSslContext(
              SpiffeSslContextFactory.SslContextOptions.builder()
                  .x509Source(source)
                  .acceptAnySpiffeId()
                  .build());
    } catch (Exception e) {
      throw new IllegalStateException("cannot start the SPIFFE Workload API source", e);
    }
    log.info("SPIFFE SSL engine factory ready, socket {}", socketPath == null ? "from SPIFFE_ENDPOINT_SOCKET" : socketPath);
  }

  @Override
  public SSLEngine createClientSslEngine(String peerHost, int peerPort, String endpointIdentification) {
    SSLEngine engine = sslContext.createSSLEngine(peerHost, peerPort);
    engine.setUseClientMode(true);
    apply(engine);
    return engine;
  }

  @Override
  public SSLEngine createServerSslEngine(String peerHost, int peerPort) {
    SSLEngine engine = sslContext.createSSLEngine(peerHost, peerPort);
    engine.setUseClientMode(false);
    engine.setNeedClientAuth(true);
    apply(engine);
    return engine;
  }

  private void apply(SSLEngine engine) {
    if (protocols != null) {
      engine.setEnabledProtocols(protocols);
    }
    if (cipherSuites != null) {
      engine.setEnabledCipherSuites(cipherSuites);
    }
  }

  /** The source follows rotation by itself. Rebuild only when the socket address changes. */
  @Override
  public boolean shouldBeRebuilt(Map<String, Object> nextConfigs) {
    return !Objects.equals(socketPath, stringOrNull(nextConfigs.get(SOCKET_PATH_CONFIG)));
  }

  @Override
  public Set<String> reconfigurableConfigs() {
    return Collections.singleton(SOCKET_PATH_CONFIG);
  }

  @Override
  public KeyStore keystore() {
    return null;
  }

  @Override
  public KeyStore truststore() {
    return null;
  }

  @Override
  public void close() throws IOException {
    if (source != null) {
      source.close();
    }
  }

  private static String stringOrNull(Object value) {
    return value == null || value.toString().isEmpty() ? null : value.toString();
  }

  private static String[] splitOrNull(Object value) {
    String s = stringOrNull(value);
    return s == null ? null : s.split("\\s*,\\s*");
  }
}

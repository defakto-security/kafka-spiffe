package security.defakto.kafka.spiffe;

import io.spiffe.provider.SpiffeSslContextFactory;
import io.spiffe.workloadapi.DefaultX509Source;
import io.spiffe.workloadapi.X509Source;
import java.io.IOException;
import java.security.KeyStore;
import java.time.Duration;
import java.util.Collections;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Function;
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
 * environment variable is used. {@code ssl.spiffe.init.timeout.ms} (default 60000) is how long the
 * broker waits for the first certificate before it fails to start, so a missing agent shows up as
 * a crash and not a hang.
 */
public final class SpiffeSslEngineFactory implements SslEngineFactory {

  static final String SOCKET_PATH_CONFIG = "ssl.spiffe.socket.path";
  static final String INIT_TIMEOUT_CONFIG = "ssl.spiffe.init.timeout.ms";
  private static final long DEFAULT_INIT_TIMEOUT_MS = 60_000;

  private static final Logger log = LoggerFactory.getLogger(SpiffeSslEngineFactory.class);

  private String socketPath;
  private X509Source source;
  private SSLContext sslContext;
  private String[] protocols;
  private String[] cipherSuites;
  private final Function<Map<String, ?>, X509Source> sourceFactory;

  /** Kafka creates the factory by name, so this is the one it uses. */
  public SpiffeSslEngineFactory() {
    this(SpiffeSslEngineFactory::workloadApiSource);
  }

  /** Lets a test supply certificates without a Workload API agent. */
  SpiffeSslEngineFactory(Function<Map<String, ?>, X509Source> sourceFactory) {
    this.sourceFactory = sourceFactory;
  }

  private static X509Source workloadApiSource(Map<String, ?> configs) {
    String timeout = stringOrNull(configs.get(INIT_TIMEOUT_CONFIG));
    try {
      return DefaultX509Source.newSource(
          DefaultX509Source.X509SourceOptions.builder()
              .spiffeSocketPath(stringOrNull(configs.get(SOCKET_PATH_CONFIG)))
              .initTimeout(Duration.ofMillis(timeout == null ? DEFAULT_INIT_TIMEOUT_MS : Long.parseLong(timeout)))
              .build());
    } catch (Exception e) {
      throw new IllegalStateException("cannot start the SPIFFE Workload API source", e);
    }
  }

  @Override
  public void configure(Map<String, ?> configs) {
    socketPath = stringOrNull(configs.get(SOCKET_PATH_CONFIG));
    protocols = splitOrNull(configs.get(SslConfigs.SSL_ENABLED_PROTOCOLS_CONFIG));
    cipherSuites = splitOrNull(configs.get(SslConfigs.SSL_CIPHER_SUITES_CONFIG));
    source = sourceFactory.apply(configs);
    try {
      // "TLS" lets the enabled-protocols setting choose the versions. java-spiffe defaults to
      // TLSv1.2, which would refuse TLSv1.3.
      sslContext =
          SpiffeSslContextFactory.getSslContext(
              SpiffeSslContextFactory.SslContextOptions.builder()
                  .sslProtocol("TLS")
                  .x509Source(source)
                  .acceptAnySpiffeId()
                  .build());
    } catch (Exception e) {
      throw new IllegalStateException("cannot build the SPIFFE TLS context", e);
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

  static String stringOrNull(Object value) {
    return value == null || value.toString().isEmpty() ? null : value.toString();
  }

  private static String[] splitOrNull(Object value) {
    String s = stringOrNull(value);
    return s == null ? null : s.split("\\s*,\\s*");
  }
}

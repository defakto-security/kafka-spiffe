package security.defakto.kafka.spiffe;

import io.spiffe.provider.SpiffeSslContextFactory;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.workloadapi.DefaultX509Source;
import io.spiffe.workloadapi.X509Source;
import java.io.IOException;
import java.security.KeyStore;
import java.time.Duration;
import java.util.Collections;
import java.util.HashSet;
import java.util.Map;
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
 * <p>The factory is for the listener that clients connect to. When the broker itself connects out on
 * that listener, it accepts only the SPIFFE IDs in {@code ssl.spiffe.server.ids}, comma-separated. With
 * none set, it refuses to connect out: otherwise any workload with an SVID could pose as a broker.
 *
 * <p>{@code ssl.spiffe.socket.path} sets the Workload API address, for example
 * {@code unix:///spirl-agent-socket/agent.sock}. When unset, the {@code SPIFFE_ENDPOINT_SOCKET}
 * environment variable is used. {@code ssl.spiffe.init.timeout.ms} (default 60000) is how long the
 * broker waits for the first certificate before it fails to start, so a missing agent shows up as
 * a crash and not a hang.
 */
public final class SpiffeSslEngineFactory implements SslEngineFactory {

  static final String SOCKET_PATH_CONFIG = "ssl.spiffe.socket.path";
  static final String SERVER_IDS_CONFIG = "ssl.spiffe.server.ids";
  static final String INIT_TIMEOUT_CONFIG = "ssl.spiffe.init.timeout.ms";
  private static final long DEFAULT_INIT_TIMEOUT_MS = 60_000;

  private static final Logger log = LoggerFactory.getLogger(SpiffeSslEngineFactory.class);

  private String socketPath;
  private X509Source source;
  private SSLContext sslContext;
  private SSLContext clientContext;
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
    String timeout = setting(configs, INIT_TIMEOUT_CONFIG);
    try {
      return DefaultX509Source.newSource(
          DefaultX509Source.X509SourceOptions.builder()
              .spiffeSocketPath(setting(configs, SOCKET_PATH_CONFIG))
              .initTimeout(Duration.ofMillis(timeout == null ? DEFAULT_INIT_TIMEOUT_MS : Long.parseLong(timeout)))
              .build());
    } catch (Exception e) {
      throw new IllegalStateException("cannot start the SPIFFE Workload API source", e);
    }
  }

  @Override
  public void configure(Map<String, ?> configs) {
    socketPath = setting(configs, SOCKET_PATH_CONFIG);
    protocols = listOrNull(configs.get(SslConfigs.SSL_ENABLED_PROTOCOLS_CONFIG));
    cipherSuites = listOrNull(configs.get(SslConfigs.SSL_CIPHER_SUITES_CONFIG));
    source = sourceFactory.apply(configs);
    try {
      if (source.getX509Svid() == null) {
        throw new IllegalStateException("the Workload API gave no SVID");
      }
      // "TLS" lets the enabled-protocols setting choose the versions. java-spiffe defaults to
      // TLSv1.2, which would refuse TLSv1.3.
      sslContext =
          SpiffeSslContextFactory.getSslContext(
              SpiffeSslContextFactory.SslContextOptions.builder()
                  .sslProtocol("TLS")
                  .x509Source(source)
                  .acceptAnySpiffeId()
                  .build());
      String serverIds = setting(configs, SERVER_IDS_CONFIG);
      if (serverIds != null) {
        Set<SpiffeId> ids = new HashSet<>();
        for (String id : serverIds.split("\\s*,\\s*")) {
          ids.add(SpiffeId.parse(id));
        }
        Set<SpiffeId> accepted = Set.copyOf(ids);
        clientContext =
            SpiffeSslContextFactory.getSslContext(
                SpiffeSslContextFactory.SslContextOptions.builder()
                    .sslProtocol("TLS")
                    .x509Source(source)
                    .acceptedSpiffeIdsSupplier(() -> accepted)
                    .build());
      }
    } catch (Exception e) {
      try {
        source.close();
      } catch (IOException closeFailure) {
        e.addSuppressed(closeFailure);
      }
      throw new IllegalStateException("cannot build the SPIFFE TLS context", e);
    }
    log.info("SPIFFE SSL engine factory ready, socket {}", socketPath == null ? "from SPIFFE_ENDPOINT_SOCKET" : socketPath);
  }

  @Override
  public SSLEngine createClientSslEngine(String peerHost, int peerPort, String endpointIdentification) {
    if (clientContext == null) {
      throw new IllegalStateException(SERVER_IDS_CONFIG + " is not set, so this listener does not connect out");
    }
    SSLEngine engine = clientContext.createSSLEngine(peerHost, peerPort);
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

  /**
   * Nothing is rebuilt. Kafka does not pass this class's own keys to a listener's factory when they
   * change (it checks a fixed list), so a changed setting would look applied and not be. Restart the
   * broker to change one.
   */
  @Override
  public boolean shouldBeRebuilt(Map<String, Object> nextConfigs) {
    return false;
  }

  @Override
  public Set<String> reconfigurableConfigs() {
    return Collections.emptySet();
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

  /**
   * Reads a setting of this class. Kafka passes a key it does not know under its listener prefix,
   * as {@code listener.name.<listener>.<key>}, and it hands every listener's keys to every factory.
   * So take the plain key if it is set, otherwise the one prefixed value, and refuse a clash
   * between listeners. {@code SPIFFE_ENDPOINT_SOCKET} avoids the question.
   */
  static String setting(Map<String, ?> configs, String key) {
    String plain = stringOrNull(configs.get(key));
    if (plain != null) {
      return plain;
    }
    Set<String> found = new java.util.TreeSet<>();
    for (Map.Entry<String, ?> e : configs.entrySet()) {
      if (e.getKey().startsWith("listener.name.") && e.getKey().endsWith("." + key) && stringOrNull(e.getValue()) != null) {
        found.add(e.getValue().toString());
      }
    }
    if (found.size() > 1) {
      throw new IllegalArgumentException(
          key + " is set to different values on different listeners; set SPIFFE_ENDPOINT_SOCKET instead");
    }
    return found.isEmpty() ? null : found.iterator().next();
  }

  /** Kafka passes these as a list, and an empty list for "not set". Accept a comma-separated string too. */
  private static String[] listOrNull(Object value) {
    if (value instanceof java.util.Collection) {
      String[] items = ((java.util.Collection<?>) value).stream().map(Object::toString).toArray(String[]::new);
      return items.length == 0 ? null : items;
    }
    String s = stringOrNull(value);
    return s == null ? null : s.split("\\s*,\\s*");
  }
}
